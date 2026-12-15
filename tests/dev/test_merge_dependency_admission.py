"""Review CP16-04 (merge boundary, with B's dependency controller): the integration controller checks the product
dependencies of the EXACT merge tree before it authorises a merge and again at I01 (the MERGE intent's
intent_authorization_current), through ``ControlPlane.dependency_controller(pid).merge_check(tree, subject=...)``.
With no dependency controller composed, only a merge tree that declares no dependency at all may merge; any
``asmh.deps.json`` or package manifest is refused (fail closed). The dependency controller here is a recording
stand-in for B's (its own tests are B's); the repository host, merge tree, engine and intent path are real."""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.core.interfaces import PolicyDenied
from asmh.sched.integration import worker as W
from asmh.sched.integration.controller import DEPS_FILE, is_dependency_manifest
from tests.dev.test_integration_controller import A, PRJ, Repo, World, task
from tests.dev.test_verify_service import needs_grader

DEPS = '{"format": "asmh-deps/1", "dependencies": []}\n'


class DependencyController:
    """Records each merge_check call; answers with ``problems``."""
    def __init__(self, problems=()):
        self.problems, self.calls = list(problems), []

    def merge_check(self, tree, *, subject):
        files = sorted(str(p.relative_to(tree)) for p in Path(tree).rglob("*") if p.is_file()) \
            if isinstance(tree, Path) else tree
        self.calls.append((files, dict(subject)))
        return list(self.problems)


def compose(w: World, dep: DependencyController | None) -> None:
    checks = w.facts.checks()
    if dep is not None:
        checks = replace(checks, dependencies=lambda t, tree: dep.merge_check(tree, subject=dict(W.MERGE_SUBJECT,
                                                                                                  task_id=t)))
    w.ctl.checks = checks


def dep_problems(E):
    return [e for e in E if e.startswith("C19.5/FR-RL-01")]


@pytest.fixture
def w(tmp_path):
    return World(tmp_path)


def test_the_deps_file_is_a_dependency_declaration():
    assert DEPS_FILE == "asmh.deps.json" and is_dependency_manifest(DEPS_FILE)
    assert is_dependency_manifest("svc/asmh.deps.json") and not is_dependency_manifest("docs/asmh.deps.md")


def test_merge_tree_paths_are_the_exact_tree(tmp_path):
    repo = Repo(tmp_path)
    tree = repo.host.tree_of(repo.main)
    assert repo.host.tree_paths(tree) == ["calc/__init__.py", "calc/config.py", "tests/test_add.py"]


@needs_grader
@pytest.mark.parametrize("files, refused", [({}, []), ({DEPS_FILE: DEPS}, [DEPS_FILE]),
                                            ({"web/package.json": "{}\n"}, ["web/package.json"])])
def test_without_a_dependency_controller_any_declaration_in_the_merge_tree_is_refused(w, files, refused):
    compose(w, None)
    t = task()
    ca = w.repo.commit("a", {**A, **files})
    mr = w.request(t, ca, "a")
    w.facts.ok(t, ca)
    w.integrate(mr)
    E, _ = w.ctl.merge_decision(mr)
    assert [p.split(" declares")[0].split(": ", 1)[1] for p in dep_problems(E)] == refused


@needs_grader
def test_the_composed_dependency_controller_sees_the_exact_merge_tree_and_its_problems_refuse(w):
    dep = DependencyController(["left-pad 1.0.0: no current product admission"])
    compose(w, dep)
    t = task()
    ca = w.repo.commit("a", {**A, DEPS_FILE: DEPS})
    mr = w.request(t, ca, "a")
    w.facts.ok(t, ca)
    w.integrate(mr)
    E, now = w.ctl.merge_decision(mr)
    assert dep_problems(E) == ["C19.5/FR-RL-01: dependencies of the merge tree are not admitted: "
                               "['left-pad 1.0.0: no current product admission']"]
    want = w.repo.host.tree_paths(now["tree"])                # the controller exported exactly the merge tree
    assert DEPS_FILE in want and all(c[0] == want for c in dep.calls)
    assert dep.calls[-1][1]["task_id"] == t
    dep.problems = []
    E, _ = w.ctl.merge_decision(mr)
    assert dep_problems(E) == []                      # admitted: the declaration no longer blocks


@needs_grader
def test_merge_with_admitted_dependencies_then_a_revoked_admission_stops_the_call_at_i01(w):
    dep = DependencyController()
    compose(w, dep)
    t = task()
    ca = w.repo.commit("a", {**A, DEPS_FILE: DEPS})
    mr = w.request(t, ca, "a")
    w.facts.ok(t, ca)
    w.integrate(mr)
    iid = w.ctl.authorise(mr)
    want = w.repo.host.tree_paths(w.ctl.requests[mr].binding["tree"])
    assert dep.calls and all(c[0] == want for c in dep.calls)        # the exact merge tree, every time
    dep.problems = ["left-pad 1.0.0: admission revoked"]             # revoked between authorisation and execution
    w.d.drain()
    assert w.intent_state(iid) == "ABORTED" and w.repo.host.head("main") == w.repo.main


@needs_grader
def test_unadmitted_dependencies_are_never_authorised(w):
    compose(w, DependencyController(["left-pad 1.0.0: no current product admission"]))
    t = task()
    ca = w.repo.commit("a", {**A, DEPS_FILE: DEPS})
    mr = w.request(t, ca, "a")
    w.facts.ok(t, ca)
    w.integrate(mr)
    with pytest.raises(PolicyDenied) as e:
        w.ctl.authorise(mr)
    assert any(i.startswith("C19.5/FR-RL-01") for i in e.value.extensions["issues"])
    assert w.repo.host.head("main") == w.repo.main


# ------------------------------------------------------------------ merge_checks (composition from committed state)
def _merge_checks(monkeypatch, project, **kw):
    monkeypatch.setattr(W, "_task", lambda engine, t: SimpleNamespace(data={"project_id": project}, state="SUCCEEDED"))
    n = lambda *a, **k: None  # noqa: E731
    return W.merge_checks(None, evidence_store_of=n, evidence_status=n, current_versions_of=n,
                          policy_allows=lambda k, b: True, policy_version=lambda: "p", **kw)


def test_merge_checks_call_the_projects_dependency_controller_with_tree_and_subject(monkeypatch):
    dep = DependencyController(["x"])
    seen = []
    c = _merge_checks(monkeypatch, PRJ, dependency_check_of=lambda pid: seen.append(pid) or dep.merge_check)
    t = task()
    assert c.dependencies(t, "a" * 40) == ["x"] and seen == [PRJ]
    assert dep.calls == [("a" * 40, dict(W.MERGE_SUBJECT, task_id=t))]
    assert W.MERGE_SUBJECT == {"principal": "asmh-integration-controller", "kind": "service",
                               "role": "integration_controller"}


def test_merge_checks_fail_closed_without_a_controller_for_the_project(monkeypatch):
    c = _merge_checks(monkeypatch, PRJ, dependency_check_of=lambda pid: None)
    assert "fail closed" in c.dependencies(task(), "a" * 40)[0]
    # not composed at all: the controller's own fallback applies (only a tree declaring nothing passes)
    assert _merge_checks(monkeypatch, PRJ).dependencies is None


def test_export_tree_writes_exactly_the_tree_into_an_empty_directory(tmp_path):
    repo = Repo(tmp_path)
    ca = repo.commit("a", {**A, DEPS_FILE: DEPS})
    tree = repo.host.tree_of(ca)
    d = repo.host.export_tree(tree, tmp_path / "x")
    got = sorted(str(p.relative_to(d)) for p in d.rglob("*") if p.is_file())
    assert got == repo.host.tree_paths(tree) and (d / DEPS_FILE).read_text() == DEPS
    with pytest.raises(Exception, match="not empty"):
        repo.host.export_tree(tree, d)


@needs_grader
def test_a_dependency_check_that_raises_refuses_the_merge(w):
    def boom(t, tree):
        raise PolicyDenied("registry unreachable")
    w.ctl.checks = replace(w.facts.checks(), dependencies=boom)
    t = task()
    ca = w.repo.commit("a", {**A, DEPS_FILE: DEPS})
    mr = w.request(t, ca, "a")
    w.facts.ok(t, ca)
    w.integrate(mr)
    E, _ = w.ctl.merge_decision(mr)
    assert any("fail closed" in e and "registry unreachable" in e for e in dep_problems(E))
