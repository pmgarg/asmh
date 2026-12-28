"""AT-FR-AD-05, the merge half (S4.5.4): a verbatim match with incompatible licensed code blocks the merge.

Real: the control plane with its dependency controller (admission, policy v5, wheels fetched from a test registry), the integration
controller with its git host and the exact merge tree, the MERGE intent and its second look at I01. The facts about the task are those of
test_integration_controller (stand-ins). The last tests ask the composed plane of phase 4, whose own check it is."""
from __future__ import annotations

import base64
import html
import json
import zipfile
from dataclasses import replace
from types import SimpleNamespace

import pytest

from asmh.core.api import PolicyDenied, ReadView, Unavailable, thaw
from asmh.release.merge_licences import merge_licences
from asmh.research import api as R
from asmh.sched.release_path import ReleasePath
from tests.dev.later_phase_data import use_phase1_data_profile_for_later_phases
from tests.dev.policy_fixtures import AGENT
from tests.dev import test_p2_lane_b_composed as P2
from tests.dev.test_dep_controller import Registry
from tests.dev.test_dependency_composed import _ctl, plane  # noqa: F401 - a fixture
from tests.dev.test_integration_controller import A, World, task
from tests.dev.release_world import MIT
from tests.dev.test_licensing import SHELL
from tests.dev.test_p2_lane_b_composed import flow  # noqa: F401 - a fixture
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 - fixtures
from tests.dev.test_verify_service import needs_grader

COPY = "import os\n\n" + SHELL.decode()


def package(at, name: str, licence: str, code: bytes = SHELL, text: str = MIT):
    """A wheel of somebody else's code, which states its licence itself."""
    at.mkdir(parents=True, exist_ok=True)
    path, info = at / f"{name}-1.0.0-py3-none-any.whl", f"{name}-1.0.0.dist-info"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr(f"{name}/words.py", code)
        z.writestr(f"{info}/METADATA", f"Metadata-Version: 2.4\nName: {name}\nVersion: 1.0.0\nLicense-Expression: {licence}\n")
        z.writestr(f"{info}/WHEEL", "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
        z.writestr(f"{info}/RECORD", "")
        if text:
            z.writestr(f"{info}/licenses/LICENSE", text)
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


# ---------------------------------------------------------------------------------------------------- what research read (CR-0136)
RAW = "https://raw.githubusercontent.com/someone/words/v1.2/"


class Web:
    """The real research broker of the plane's project, over a network that is made here."""

    def __init__(self, m):
        self.m, self.pages = m, {}
        self.broker = R.ResearchBroker(m.p.cp.engine, lambda url: (200, *self.pages[url]), R.SourceCatalog(), extra_allow=("raw.githubusercontent.com", "github.com", "code.example"))

    def read(self, url: str, body: bytes, kind: str = "text/plain", project: str | None = None) -> str:
        self.pages[url] = (kind, body)
        return self.broker.fetch(project_id=project or self.m.pid, task_id="t", run_id="r", url=url).digest

    def records(self, monkeypatch, change):
        """The plane's records of what was read, as somebody left them: `change(kind, data)` -> the data, or None."""
        real = ReadView.projections

        def projections(view, kind):
            out = []
            for p in real(view, kind):
                d = change(kind, thaw(p.data)) if kind.startswith("record:research_") else thaw(p.data)
                out += [] if d is None else [SimpleNamespace(data=d)]
            return out
        monkeypatch.setattr(ReadView, "projections", projections)


@pytest.fixture
def web(m):
    _ctl(m.p, m.pid, m.reg, m.at)                                 # for the approved policy; no package is fetched
    return Web(m)


def as_page(code: str) -> bytes:
    return ("<!DOCTYPE html><html><body><table>" + "".join(f"<tr><td class='n' data-line='{n}'></td><td><span>{html.escape(x)}</span></td></tr>\n" for n, x in enumerate(code.splitlines()))
            + "</table></body></html>").encode()


@pytest.mark.parametrize("url, kind, form", [
    (RAW + "words.py", "text/plain", lambda s: s), ("https://github.com/someone/words/blob/v1.2/words.py", "text/html", lambda s: as_page(s.decode())),
    ("https://github.com/someone/words/blob/v1.2/words.py", "text/html", lambda s: b"<html><script type='application/json'>" + json.dumps({"rawLines": s.decode().splitlines()}).encode() + b"</script></html>"),
    ("https://code.example/api/contents/words.py", "application/json", lambda s: json.dumps({"encoding": "base64", "content": base64.encodebytes(s).decode()}).encode())],
    ids=["raw file", "page", "data in a page", "base64 answer"])
def test_a_copy_of_a_repository_that_research_read_is_not_merged(m, web, url, kind, form):
    """AT-FR-AD-05, NEGATIVE: "Licence scanning shall include accessed research reference repositories", in every form in which a code host hands a file out. What was read
    is taken from the broker's records, not from the agent; nothing states its licence, so the policy permits no copy. Read for another project: another project's matter."""
    web.read(url, form(SHELL), kind, project="prj_01J0000000000000000000000Z")
    assert m.said({"calc/own.py": COPY})[1] == []
    web.read(url, form(SHELL), kind)
    _mr, ((code, why),) = m.said({"calc/words.py": COPY}, "b")
    assert code == "LICENSED_CODE_COPIED" and url in why and "not stated" in why
    assert m.said({"calc/other.py": "x = 1\n"}, "c")[1] == []


def test_a_permitted_reference_repository_may_be_reused_with_its_licence_text(m, web):
    """AT-FR-AD-05, the honest case, "subject to the reuse policy": the broker read the licence text at the top of the same repository and version. The release is told of the copy,
    with that text, for its NOTICE. The licence of another version, or one with a further condition, permits nothing."""
    web.read(RAW + "src/words.py", SHELL)
    web.read(RAW.replace("v1.2", "v1.3") + "LICENSE", MIT.encode())
    tree = m.w.repo.host.tree_of(m.w.repo.commit("x", {"calc/words.py": COPY}))
    check = m.w.ctl.checks.licences
    assert [r.code for r in check("t", "c", tree)] == ["LICENSED_CODE_COPIED"]
    web.read(RAW + "LICENSE", MIT.encode())
    assert check("t", "c", tree) == []
    said = check.copied(tree)
    (copy,) = said["found"]
    assert said["compared"] == 3 and copy["licence"] == "MIT" and copy["texts"] == [["LICENSE", MIT]] and copy["files"] == ["calc/words.py"] and RAW + "src/words.py" in copy["work"]
    path = SimpleNamespace(_licences=None, cp=m.p.cp, project_id=m.pid, gates=SimpleNamespace(_ports=lambda pid: {"host": m.w.repo.host}))
    assert ReleasePath._copied(path, tree) == said                # what the release path of the plane asks is this check
    web.read(RAW + "COPYING", (MIT + "\nNot for commercial use.\n").encode())
    assert [r.code for r in check("t", "c", tree)] == ["LICENSED_CODE_COPIED"]


@pytest.mark.parametrize("change", [
    lambda kind, d: None if kind.endswith("_source") else d, lambda kind, d: {**d, "text": ""} if "text" in d else d, lambda kind, d: {**d, "text": "x = 1\n"} if "text" in d else d,
    lambda kind, d: {k: v for k, v in d.items() if k != "text"}], ids=["gone", "empty", "another content", "no text"])
def test_what_research_read_and_nobody_can_compare_is_no_pass(m, web, monkeypatch, change):
    """AT-FR-AD-05, NEGATIVE: a repository was accessed, and its content is not there: the merge waits, a release is told so. The change itself is harmless."""
    web.read(RAW + "words.py", SHELL)
    web.records(monkeypatch, change)
    _mr, ((code, why),) = m.said({"calc/own.py": "x = 1\n"})
    assert code == "LICENCE_CHECK_ERROR" and RAW + "words.py" in why
    with pytest.raises(Unavailable, match="nobody can say now"):
        m.w.ctl.checks.licences.copied(m.w.repo.host.tree_of(m.w.repo.main))


def test_content_that_is_no_text_is_no_pass(m, web):
    """AT-FR-AD-05, NEGATIVE: a code host answered "text" with a packed file; the words in it cannot be read."""
    web.read(RAW + "all.txt", b"PK\x03\x04\x00" + SHELL)
    assert [c for c, _ in m.said({"calc/own.py": "x = 1\n"})[1]] == ["LICENCE_CHECK_ERROR"]


def test_a_repository_of_the_paper_contract_that_the_harness_did_not_read(m, web):
    """AT-FR-AD-05, NEGATIVE: the agent says that the contract rests on a file of a repository. Its word is no proof that the file was compared: the merge waits until the
    broker has read exactly this file at this commit. A contract that is not in force is handed to nobody."""
    e = {"repo": "https://github.com/someone/words", "commit": "a" * 40, "path": "src/words.py"}
    put = lambda status, n: m.p.cp.engine.put_record("paper_contract", "art_01J00000000000000000000001", {"contract": {"reference_evidence": [e]}, "status": status},  # noqa: E731
                                                     project_id=m.pid, actor={"id": "somebody", "kind": "service"}, idempotency_key=f"pc{n}", expected_version=n - 1)
    put("FREEZE_REJECTED", 1)
    mr, said = m.said({"calc/own.py": "x = 1\n"})
    assert said == []
    put("FROZEN", 2)
    ((code, why),) = m.again(mr)
    assert code == "LICENCE_CHECK_ERROR" and "did not read itself" in why
    web.read(f"https://raw.githubusercontent.com/someone/words/{'b' * 40}/src/words.py", SHELL)
    assert m.again(mr)
    web.read(f"https://raw.githubusercontent.com/someone/words/{'a' * 40}/src/words.py", SHELL)
    assert m.again(mr) == []


# ---------------------------------------------------------------------------------------------------- the composed plane of phase 4
@needs_grader
@pytest.mark.parametrize("licence", ["GPL-3.0-only", "MIT"])
def test_the_plane_of_phase_4_refuses_the_merge_itself_and_no_port_leaves_the_check_out(flow, monkeypatch, tmp_path, licence):  # noqa: F811
    """AT-FR-AD-05: a candidate that passed its verification and holds a copy. No release exists: it is the merge that is refused, although
    the caller's own ports say that there is no such check. The same copy of permitted code is merged."""
    use_phase1_data_profile_for_later_phases(monkeypatch)         # STAND-IN: the owner has approved no data profile for phase 4 (CR-0135)
    composed = P2.verification_plane

    def of_phase_4(cp, *a, **kw):                                 # the requirements and the design before it are phase 2's
        cp.engine.enabled_phase = 4
        return composed(cp, *a, **kw)
    monkeypatch.setattr(P2, "verification_plane", of_phase_4)
    reg = Registry(tmp_path / "registry")

    def fetched(f):
        reg.add_wheel(package(tmp_path / "src", "words", licence), licence=licence)
        out = _ctl(f.p, f.p.prj, reg, tmp_path).request([{"name": "words", "version": "1.0.0"}], root="words", subject=AGENT)
        assert (out.status == "ADMITTED") is (licence == "MIT"), out
    try:
        f = flow(extra={"calc/words.py": COPY}, before_merge=fetched, merge_ports={"licences": None, "undeclared_dependencies_of": lambda t, c: []})
        before = f.host.head("main")
        assert f.verify()[0]["action"] == "T12"
        if licence == "MIT":
            f.merge()
            assert f.host.head("main") == f.request().reconciliation.merge_commit
            return
        for name in ("integration", "phase2", "integration"):
            f.worker(name)
        r = f.request()
        assert r.status == "REFUSED" and r.intent is None and "FR-AD-05" in str(r.refusal) and "calc/words.py:" in str(r.refusal), (r.status, r.refusal)
        assert f.host.head("main") == before and not f.p.listing("release")
    finally:
        reg.close()


def test_from_phase_4_a_controller_without_the_check_merges_nothing(m):
    """AT-FR-AD-05, NEGATIVE: absent is no answer; before phase 4 the story does not exist."""
    m.w.ctl.checks = replace(m.w.ctl.checks, licences=None)
    for phase, codes in ((3, []), (4, ["LICENCE_CHECK_ERROR"])):
        m.w.engine.enabled_phase = phase
        assert [c for c, _ in m.said({f"calc/n{phase}.py": "x = 1\n"}, f"b{phase}")[1]] == codes
