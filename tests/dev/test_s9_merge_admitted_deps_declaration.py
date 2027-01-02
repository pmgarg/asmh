"""B's section 9 scenario, merge side (S1.17.1, C19.5/P17): a candidate that declares its admitted dependencies the one
sanctioned way (root ``asmh.deps.json``) must not be refused as "never admitted".

Before: merge_checks' default ``undeclared`` flagged every changed dependency manifest, DEPS_FILE included, so with B's
dependency controller composed (which checks exactly that file on the merge tree, ``dependencies``) the merge was
still refused: "C19.5/P17: the candidate imports packages never admitted as product dependencies: ['asmh.deps.json']".
Now: with a dependency controller composed for the project, the ROOT asmh.deps.json is left to it; every other manifest
and any nested asmh.deps.json is still flagged, and without a controller the root declaration is flagged too."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from asmh.sched.integration import worker as W

CAND = "c" * 40


class Host:
    def __init__(self, changed):
        self.changed = list(changed)

    def head(self, branch):
        return "b" * 40

    def changed_paths(self, base, cand):
        assert cand == CAND
        return list(self.changed)

    def file_reader(self, treeish):
        assert treeish == CAND
        return lambda path: None


def _undeclared(monkeypatch, changed, controller):
    monkeypatch.setattr(W, "_task", lambda engine, tid: SimpleNamespace(
        state="VERIFIED", data={"project_id": "prj_1", "verification_job": {"by": "asmh-verification-controller",
                                                                            "candidate": CAND}}))
    kw = dict(evidence_store_of=lambda p: None, evidence_status=lambda *a, **k: "CURRENT",
              current_versions_of=lambda p, d: None, policy_allows=lambda a, b: True, policy_version=lambda: "1",
              host_of=lambda pid: Host(changed))
    if controller is not None:
        kw["dependency_check_of"] = lambda pid: controller if pid == "prj_1" else None
    return W.merge_checks(None, **kw).undeclared_dependencies("tsk_1")


@pytest.mark.parametrize("changed, controller, flagged", [
    (["asmh.deps.json", "server.py"], lambda tree, subject: [], []),                       # the fix (before: flagged)
    (["asmh.deps.json"], None, ["asmh.deps.json"]),                                         # nothing can verify it
    (["svc/asmh.deps.json", "requirements.txt", "asmh.deps.json"], lambda tree, subject: [],
     ["requirements.txt", "svc/asmh.deps.json"]),                                           # others stay flagged
    (["pyproject.toml"], lambda tree, subject: [], ["pyproject.toml"]),
])
def test_only_the_root_declaration_is_left_to_the_composed_dependency_controller(monkeypatch, changed, controller,
                                                                                  flagged):
    assert _undeclared(monkeypatch, changed, controller) == flagged


def test_a_controller_port_that_has_no_controller_for_the_project_still_flags_the_declaration(monkeypatch):
    monkeypatch.setattr(W, "_task", lambda engine, tid: SimpleNamespace(
        state="VERIFIED", data={"project_id": "prj_other", "verification_job": {"by": "asmh-verification-controller",
                                                                                "candidate": CAND}}))
    c = W.merge_checks(None, evidence_store_of=lambda p: None, evidence_status=lambda *a, **k: "CURRENT",
                       current_versions_of=lambda p, d: None, policy_allows=lambda a, b: True,
                       policy_version=lambda: "1", host_of=lambda pid: Host(["asmh.deps.json"]),
                       dependency_check_of=lambda pid: (lambda tree, subject: []) if pid == "prj_1" else None)
    assert c.undeclared_dependencies("tsk_1") == ["asmh.deps.json"]
