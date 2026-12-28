"""An outage in phase 2's own places (internal review V-H2-01): a source archive's host, the archive's placement and the phase 2 turn. It is
waited out; it is never a fact about the archive, a result of the candidate's suite or a refusal of a merge request."""
from __future__ import annotations

import errno
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.core.api import Outage, PolicyDenied
from asmh.evals import deployment_dependencies as DD
from asmh.sched.phase2 import Phase2
from asmh.security.dep_install import InstallRefused
from asmh.security.source_archives import GithubArchives
from asmh.verify.native_verify import NativeSession
from tests.dev.test_cp33_h2_outages import _down
from tests.dev.test_p2_dependency_deployment import NEEDS_DATA, REPO, _compose, _platform, approve, world  # noqa: F401
from tests.dev.test_p2_source_archives import _admit, _controller, host  # noqa: F401
from tests.dev.test_dep_controller import AGENT

LIMIT = b'{"message": "API rate limit exceeded for 203.0.113.7."}'


def _limited(self, url, **_k):
    return 403, LIMIT, url


@pytest.mark.parametrize("kind", ["refused", "cut", "503", "429", "html", "limit"])
def test_an_archive_host_that_is_down_decides_nothing(base_registry, host, tmp_path, monkeypatch, kind):  # noqa: F811
    w, ctl = _controller(base_registry, host, tmp_path)
    lock, sha = host.pin(host.commit({"a": "1"}))
    aid = _admit(w, ctl, lock, sha)
    with monkeypatch.context() as m:
        m.setattr(type(ctl.registry.fetcher), "get", _limited if kind == "limit" else _down(kind))
        with pytest.raises(Outage):
            ctl.request(lock, root=lock[0]["name"], subject=AGENT, expected_sha256=sha)
        with pytest.raises(Outage):
            ctl.place(aid, tmp_path / "down", subject=AGENT)
    ctl.place(aid, tmp_path / "up", subject=AGENT)
    assert (tmp_path / "up" / "a").read_text() == "1"


def test_a_refusal_of_the_archive_host_is_still_a_refusal(monkeypatch):
    reg = GithubArchives([REPO])
    monkeypatch.setattr(type(reg.fetcher), "get", lambda self, url, **_k: (403, b'{"message": "Not allowed"}', url))
    with pytest.raises(PolicyDenied):
        reg._json(f"/repos/{REPO}")


@pytest.mark.parametrize("code, raises", [(errno.ENOSPC, OSError), (errno.ENAMETOOLONG, InstallRefused)])
def test_a_full_disk_is_no_refusal_of_the_archive(base_registry, host, tmp_path, monkeypatch, code, raises):  # noqa: F811
    w, ctl = _controller(base_registry, host, tmp_path)
    lock, sha = host.pin(host.commit({"a": "1"}))
    aid = _admit(w, ctl, lock, sha)
    real = Path.write_bytes

    def write(self, data):
        if tmp_path / "t" in self.parents:
            raise OSError(code, "no")
        return real(self, data)
    monkeypatch.setattr(Path, "write_bytes", write)
    with pytest.raises(raises) as e:
        ctl.place(aid, tmp_path / "t", subject=AGENT)
    assert isinstance(e.value, InstallRefused) == (raises is InstallRefused) and not (tmp_path / "t").exists()


@pytest.mark.parametrize("fault, judged", [(Outage("GitHub is down"), False), (OSError(errno.ENOSPC, "full"), False),
                                           (PolicyDenied("revoked"), True)])
def test_the_own_suite_is_not_judged_on_an_outage(tmp_path, fault, judged):
    def place(*_a, **_k):
        raise fault
    s = NativeSession.__new__(NativeSession)
    s.native = {"test_command": ["sh", "t.sh"], "test_archives": ["adm_1"]}
    s.tool, s._sb = SimpleNamespace(place_archive=place), SimpleNamespace(output=lambda rel: tmp_path / "out" / rel)
    s._check = lambda: None
    if judged:
        assert s.own_tests()[:2] == ("UNVERIFIABLE", "NOT_RUN")
    else:
        with pytest.raises(type(fault)):
            s.own_tests()


def test_a_build_waits_while_its_archive_waits_for_its_host_or_for_the_owner(world, approve, base_registry, monkeypatch):  # noqa: F811
    config, fetchers, _ = world
    approve()
    monkeypatch.setattr(DD, "OUTAGE_RETRY_S", 0)
    p = _platform(base_registry)
    with monkeypatch.context() as m:
        m.setattr(type(fetchers["other"]), "get", _down("503"))
        st = _compose(p, config(), fetchers)
        assert "answered 503" in st.waiting(NEEDS_DATA) and st.work(p.prj) == [] and "answered 503" in st.waiting(NEEDS_DATA)
        monkeypatch.setattr(DD, "OUTAGE_RETRY_S", 30)
        assert st.work(p.prj) == [] and st.work(p.prj) == [] and "answered 503" in st.waiting(NEEDS_DATA)        # in the pause too
        assert st.waiting({"build_command": ["sh"]}) is st.waiting(None) is None                                # nothing that reads it
    st._later.clear()
    assert st.work(p.prj) == [] and "the owner has not decided" in st.waiting(NEEDS_DATA)
    p.grant(st.approvals[REPO])
    assert [a["action"] for a in st.work(p.prj)] == ["SOURCE_ARCHIVE_ADMITTED"] and st.waiting(NEEDS_DATA) is None


def test_the_phase_2_turn_raises_an_outage_after_every_step_had_its_turn():
    done = []

    def trace(_pid):
        raise Outage("the index is down")
    me = Phase2.__new__(Phase2)
    me._controllers = {"prj": SimpleNamespace(project_requests=dict)}
    me.cp = SimpleNamespace(trace_maintainer=lambda: SimpleNamespace(step=trace), waits=SimpleNamespace(clear=lambda _pid, _key: None))
    me.package = SimpleNamespace(step=lambda pid: done.append(pid) or [])
    with pytest.raises(Outage):
        me.work("prj")
    assert done == ["prj"]
