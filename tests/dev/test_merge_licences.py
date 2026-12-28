"""AT-FR-AD-05, the merge half (S4.5.4): a verbatim match with incompatible licensed code blocks the merge.

Real: the control plane with its dependency controller (admission, policy v5, wheels fetched from a test registry), the integration
controller with its git host and the exact merge tree, the MERGE intent and its second look at I01. The facts about the task are those of
test_integration_controller (stand-ins); that the plane composes the check from phase 4: the last test."""
from __future__ import annotations

import zipfile
from dataclasses import replace
from types import SimpleNamespace

import pytest

from asmh.core.api import PolicyDenied
from asmh.release.merge_licences import merge_licences
from tests.dev.policy_fixtures import AGENT
from tests.dev.test_dependency_composed import _ctl, plane  # noqa: F401 - a fixture
from tests.dev.test_integration_controller import A, World, task
from tests.dev.test_licensing import SHELL
from tests.dev.test_verify_service import needs_grader

COPY = "import os\n\n" + SHELL.decode()


def package(at, name: str, licence: str, code: bytes = SHELL):
    """A wheel of somebody else's code, which states its licence itself."""
    at.mkdir(parents=True, exist_ok=True)
    path, info = at / f"{name}-1.0.0-py3-none-any.whl", f"{name}-1.0.0.dist-info"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr(f"{name}/words.py", code)
        z.writestr(f"{info}/METADATA", f"Metadata-Version: 2.4\nName: {name}\nVersion: 1.0.0\nLicense-Expression: {licence}\n")
        z.writestr(f"{info}/WHEEL", "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
        z.writestr(f"{info}/RECORD", "")
    return path


class Merges:
    def __init__(self, at, p, pid, reg):
        self.at, self.p, self.pid, self.reg, self.w = at, p, pid, reg, World(at / "world")
        self.w.ctl.checks = replace(self.w.facts.checks(), licences=merge_licences(p.cp, pid, host=self.w.repo.host, target="main"))

    def fetches(self, licence: str, name: str = "words"):
        """The project asks for the package; what the policy says of its licence is the controller's."""
        self.ctl = self.p.cp._dependencies.get(self.pid) or _ctl(self.p, self.pid, self.reg, self.at)
        self.reg.add_wheel(package(self.at / "src", name, licence), licence=licence)
        return self.ctl.request([{"name": name, "version": "1.0.0"}], root=name, subject=AGENT)

    def said(self, files, branch="a"):
        """(the merge request, [(code, reason)] of the licence check in the merge decision)."""
        t = task()
        ca = self.w.repo.commit(branch, {**A, **files})
        mr = self.w.request(t, ca, branch)
        self.w.facts.ok(t, ca)
        self.w.integrate(mr)
        return mr, self.again(mr)

    def again(self, mr):
        return [(e.code, str(e)) for e in self.w.ctl.merge_decision(mr)[0] if getattr(e, "code", "").startswith("LICEN")]


@pytest.fixture
def m(plane, tmp_path):  # noqa: F811
    p, pid, reg = plane
    return Merges(tmp_path, p, pid, reg)


@needs_grader
def test_a_copy_of_a_package_the_policy_refused_is_never_merged(m):
    """AT-FR-AD-05, NEGATIVE: the agent asked for a GPL package, was refused, and wrote its code into the product instead."""
    out = m.fetches("GPL-3.0-only")
    assert out.status != "ADMITTED", out
    mr, ((code, why),) = m.said({"calc/words.py": COPY})
    assert code == "LICENSED_CODE_COPIED" and "calc/words.py:" in why and "words 1.0.0: words/words.py (GPL-3.0-only" in why
    with pytest.raises(PolicyDenied) as e:
        m.w.ctl.authorise(mr)
    assert any("FR-AD-05" in i for i in e.value.extensions["issues"]) and m.w.repo.host.head("main") == m.w.repo.main


@needs_grader
def test_own_code_and_a_permitted_copy_are_merged(m):
    """AT-FR-AD-05, the honest case: with an MIT package fetched, and a copy of it in the product, the merge goes through."""
    assert m.fetches("MIT").status == "ADMITTED"
    mr, said = m.said({"calc/words.py": COPY})
    assert said == []
    iid = m.w.ctl.authorise(mr)
    m.w.d.drain()
    assert m.w.intent_state(iid) == "CONFIRMED" and m.w.repo.host.head("main") != m.w.repo.main


@needs_grader
def test_a_package_fetched_after_the_authorisation_stops_the_merge_at_i01(m):
    """AT-FR-AD-05, NEGATIVE: the second look, when the intent is claimed, is made with what is known then."""
    mr, said = m.said({"calc/words.py": COPY})
    assert said == []                                             # nobody fetched it: a limit, and the module says so
    iid = m.w.ctl.authorise(mr)
    m.fetches("GPL-3.0-only")
    m.w.d.drain()
    assert m.w.intent_state(iid) == "ABORTED" and m.w.repo.host.head("main") == m.w.repo.main


@needs_grader
def test_what_the_target_holds_already_is_not_the_changes_copy(m):
    """AT-FR-AD-05: an old file, also under a new name or with another line, blocks nobody; one more copy in another file does."""
    m.w.repo.main = m.w.repo.commit("main", {"old/words.py": COPY}, new=False)
    m.fetches("GPL-3.0-only")
    assert m.said({"calc/moved.py": COPY, "old/words.py": COPY + "\nmore = 1\n"})[1] == []
    _mr, ((code, why),) = m.said({"calc/more.py": COPY + "\nmore = 2\n"}, "b")
    assert code == "LICENSED_CODE_COPIED" and "calc/more.py" in why


@needs_grader
def test_an_index_with_a_hole_is_a_wait_and_no_answer(m):
    """AT-FR-AD-05, NEGATIVE: the wheel of an admission is gone, or damaged; it is back: decided again."""
    m.fetches("MIT")
    (wheel,) = m.ctl.wheelhouse.glob("words*.whl")
    data = wheel.read_bytes()
    wheel.unlink()
    mr, ((code, why),) = m.said({"calc/other.py": "x = 1\n"})
    assert code == "LICENCE_CHECK_ERROR" and "words 1.0.0" in why
    wheel.write_bytes(data[:200])
    assert [c for c, _ in m.again(mr)] == ["LICENCE_CHECK_ERROR"]
    wheel.write_bytes(data)
    assert m.again(mr) == []


@needs_grader
@pytest.mark.parametrize("composed, code", [(True, "LICENSED_CODE_COPIED"), (False, "LICENCE_CHECK_ERROR")])
def test_a_licence_header_counts_without_any_package(m, composed, code):
    """AT-FR-AD-05, NEGATIVE: a file that says it is under the GPL; without an approved policy nobody can judge it, so it waits. A project
    that fetched nothing has an empty index: its own files pass."""
    if composed:
        _ctl(m.p, m.pid, m.reg, m.at)
    assert m.said({"calc/own.py": "x = 1\n"})[1] == []
    _mr, found = m.said({"calc/taken.py": "# SPDX-License-Identifier: GPL-3.0-only\nx = 2\n"}, "b")
    assert [c for c, _ in found] == [code]


def test_packages_of_a_project_whose_controller_is_gone_are_not_forgotten(m):
    """AT-FR-AD-05, NEGATIVE: its admissions say that packages were fetched; without the controller nobody can read them."""
    m.fetches("MIT")
    m.p.cp._dependencies.clear()
    (found,) = m.w.ctl.checks.licences("t", "c", m.w.repo.host.tree_of(m.w.repo.main))
    assert found.code == "LICENCE_CHECK_ERROR"


def test_an_archive_counts_by_what_its_registry_said(m, monkeypatch):
    """AT-FR-AD-05: source archives for tests are fetched code too; one without a stated licence permits no copy."""
    import gzip
    import io
    import tarfile
    raw, box = io.BytesIO(), m.at / "archives"
    with tarfile.open(fileobj=raw, mode="w") as t:
        i = tarfile.TarInfo("repo-1/words.py")
        i.size = len(SHELL)
        t.addfile(i, io.BytesIO(SHELL))
    box.mkdir()
    (box / "one.tar.gz").write_bytes(gzip.compress(raw.getvalue()))
    _ctl(m.p, m.pid, m.reg, m.at)
    monkeypatch.setitem(m.p.cp._source_archives, m.pid, SimpleNamespace(wheelhouse=box))
    tree = m.w.repo.host.tree_of(m.w.repo.commit("a", {"calc/words.py": COPY}))
    (found,) = m.w.ctl.checks.licences("t", "c", tree)
    assert found.code == "LICENSED_CODE_COPIED" and "source archive" in found and "not stated" in found
