"""Owner decision 6 (S2.7.4, FR-RL-01): source archives pinned by commit, tree and sha256 from named repositories, for the test command
only. Real parts: the policy engine on a signed bundle, approvals, engine records, the guarded fetcher (its transport ends at a local
server), git (which makes the archives), and the C++ verifier image for the placement test.

TRUST: the organisation's repository list, the policy bundle and the approval records. The archive and the host's answers are
untrusted. Probes: ABSENT (no such commit, no hash, no controller), EMPTY archive, OLDER COPY (another commit's archive), ALTERED
together with the hash (content that is not the pinned tree) and the ALTERNATE PATH (the package installer, the merge check, a review
by the security approver, the base bundle without the owner's change)."""
from __future__ import annotations

import hashlib
import io
import json
import shutil
import subprocess
import tarfile
from dataclasses import replace
from types import SimpleNamespace

import pytest

from asmh.core.api import AsmhError, PolicyDenied, ValidationError
from asmh.core.store import InMemoryStateStore
from asmh.policy.api import PolicyBundleRegistry, PolicyEngine, PolicyEnforcementPoint
from asmh.security.admission import OrgContext
from asmh.security.dep_install import EngineDependencyAdmissions, InstallRefused, install_admitted
from asmh.security.dep_sources import GuardedFetcher
from asmh.security.source_archives import GITHUB, GithubArchives, SourceArchiveController, archive_files, git_tree
from asmh.verify.native_verify import NativeToolchain, native_plan
from asmh.verify.service import freeze
from tests.dev import test_native_verify as NV
from tests.dev.policy_fixtures import AGENT, PRJ, action_input, admission_v5, copy_next, sign
from tests.dev.test_approvals import World
from tests.dev.test_dep_controller import PUBLIC, Registry
from tests.dev.test_dependency_admission import DOC
from tests.dev.test_native_verify import needs_native
from tests.dev.test_verify_service import git

REPO = "acme/test-data"
OWNER = {"id": "olivia", "kind": "human"}


class Host(Registry):
    """GitHub's three answers for one repository, and its archives."""

    def __init__(self, root, licence=None):
        super().__init__(root)
        self.dns = {"api.github.com": [PUBLIC], "codeload.github.com": [PUBLIC]}
        self.src, self.licence, self.archives, self.stated = root / "src", licence, {}, {}
        self.src.mkdir()
        git(self.src, "init", "-q")

    def commit(self, files):
        for k, v in files.items():
            (self.src / k).parent.mkdir(parents=True, exist_ok=True)
            (self.src / k).write_text(v)
        git(self.src, "add", "-A")
        git(self.src, "-c", "user.name=b", "-c", "user.email=b@x", "commit", "-q", "-m", "c")
        c = git(self.src, "rev-parse", "HEAD")
        self.stated[c] = git(self.src, "rev-parse", "HEAD^{tree}")
        self.archives[c] = subprocess.run(["git", "-C", str(self.src), "archive", "--format=tar.gz", "--prefix=test-data/", c],
                                          check=True, capture_output=True).stdout
        return c

    def pin(self, c):
        return [{"name": REPO, "version": f"{c}.{self.stated[c]}"}], {REPO: "sha256:" + hashlib.sha256(self.archives[c]).hexdigest()}

    def route(self, path):
        p = path.split("?")[0].strip("/").split("/")
        if p[:3] == [*REPO.split("/"), "tar.gz"]:
            return self.archives.get(p[3])
        if p[:3] != ["repos", *REPO.split("/")]:
            return None
        if len(p) == 3:
            return json.dumps({"created_at": "2020-01-01T00:00:00Z"}).encode()
        if p[3] == "license":
            return json.dumps({"license": {"spdx_id": self.licence}}).encode() if self.licence else None
        return json.dumps({"sha": p[4], "commit": {"tree": {"sha": self.stated[p[4]]}}}).encode() if p[4] in self.stated else None

    def source(self, clock):
        return GithubArchives([REPO], clock=clock, fetcher=GuardedFetcher(GITHUB, resolve=self.resolve, connect=self.connect,
                                                                         tls=lambda s, h: s))


ORG = OrgContext(approved_registries={"other": frozenset({"github.com"})}, registry_sources={"other": {"github.com": GITHUB}},
                 source_repositories=frozenset({REPO}))


@pytest.fixture
def proposed_registry(policy_trust, policy_keys, tmp_path):
    """The PROPOSED next base bundle, signed with the tests' synthetic keys."""
    b = copy_next(tmp_path / "bundle")
    sign(b, policy_keys)
    reg = PolicyBundleRegistry(policy_trust)
    reg.load(b)
    yield reg
    reg.close()


def _controller(registry, host, tmp_path, org=ORG, doc=None):
    w = World(InMemoryStateStore(), registry=registry)
    pep = PolicyEnforcementPoint(PolicyEngine(registry, w.engine.store, clock=w.clock), approvals=w.svc)
    return w, SourceArchiveController(
        w.engine, project_id=PRJ, pep=pep, approvals=w.svc, registry=host.source(w.clock), org=org, admission_policy=doc or admission_v5(),
        wheelhouse=tmp_path / "archives", clock=w.clock,
        policy_input=lambda s, t, target, p: action_input(t, target, dict(p), subject=dict(s), risk="LOW"))


@pytest.fixture
def host(tmp_path):
    h = Host(tmp_path / "host")
    yield h
    h.close()


def _admit(w, ctl, lock, sha):
    out = ctl.request(lock, root=REPO, subject=AGENT, expected_sha256=sha)
    assert out.status == "APPROVAL_REQUIRED", out
    w.svc.grant(out.approval_id, OWNER, w.svc.record(out.approval_id)["binds_digest"])
    out = ctl.request(lock, root=REPO, subject=AGENT, expected_sha256=sha)
    assert out.status == "ADMITTED", out
    return out.admission_id


def test_the_owner_admits_the_exact_archive_and_only_the_test_placement_uses_it(proposed_registry, host, tmp_path):
    c = host.commit({"a/b.json": "{}", "a.b": "x", "z": "last"})
    w, ctl = _controller(proposed_registry, host, tmp_path)
    lock, sha = host.pin(c)
    out = ctl.request(lock, root=REPO, subject=AGENT, expected_sha256=sha)
    assert out.status == "APPROVAL_REQUIRED" and any("UNKNOWN_FACT" in r for r in out.rules)         # unknown licence and facts
    with w.engine.store.read() as u:
        assert u.projections.get("approval", out.approval_id).data["required_role"] == "owner"
    with pytest.raises(AsmhError):                                                                  # not the owner's decision
        w.svc.grant(out.approval_id, {"id": "sec", "kind": "human"}, w.svc.record(out.approval_id)["binds_digest"])
    aid = _admit(w, ctl, lock, sha)
    ctl.place(aid, tmp_path / "t", subject=AGENT)
    assert (tmp_path / "t/a/b.json").read_text() == "{}" and (tmp_path / "t/z").stat().st_mode & 0o222 == 0
    # never a package, never a merge dependency
    with pytest.raises(InstallRefused):
        ctl.install(aid, tmp_path / "p", subject=AGENT, purpose="product")
    with pytest.raises(InstallRefused):
        install_admitted(aid, admissions=EngineDependencyAdmissions(w.engine, project_id=PRJ, clock=w.clock),
                         wheelhouse=tmp_path / "archives", target=tmp_path / "p")
    assert ctl.merge_check(tmp_path, subject=AGENT) and not (tmp_path / "p").exists()
    # a licence that appears later is another view: a new decision
    host.licence = "GPL-3.0-only"
    with pytest.raises(InstallRefused):
        ctl.place(aid, tmp_path / "t2", subject=AGENT)
    host.licence = None
    ctl.revoke(aid, reason="withdrawn", by={**OWNER, "role": "owner"})
    with pytest.raises(InstallRefused, match="revoked"):
        ctl.place(aid, tmp_path / "t2", subject=AGENT)
    assert not (tmp_path / "t2").exists()


def test_without_the_owners_policy_change_nothing_is_admitted(base_registry, host, tmp_path):
    _w, ctl = _controller(base_registry, host, tmp_path)
    lock, sha = host.pin(host.commit({"a": "1"}))
    with pytest.raises(PolicyDenied):
        ctl.request(lock, root=REPO, subject=AGENT, expected_sha256=sha)


def test_the_admission_policy_must_approve_source_archives(proposed_registry, host, tmp_path):
    v5 = admission_v5()
    for doc in (DOC, {k: v for k, v in v5.items() if k != "source_archives"}, {**v5, "source_archives": {}},
                {**v5, "source_archives": {**v5["source_archives"], "scope": "product"}}):
        with pytest.raises(PolicyDenied, match="does not approve source archives"):
            _controller(proposed_registry, host, tmp_path, doc=doc)


def test_every_pin_is_checked_against_the_content(proposed_registry, host, tmp_path):
    old = host.commit({"a": "1"})
    new = host.commit({"a": "2"})
    _w, ctl = _controller(proposed_registry, host, tmp_path)
    lock, sha = host.pin(new)

    def refused(lock, sha, err=(PolicyDenied, ValidationError)):
        with pytest.raises(err):
            ctl.request(lock, root=lock[0]["name"], subject=AGENT, expected_sha256=sha)
    refused(lock, None)                                                                             # no pinned hash
    refused(lock, {REPO: "sha256:" + "0" * 64})
    refused([dict(lock[0], version=new)], sha)                                                      # no tree
    refused([dict(lock[0], version="main." + host.stated[new])], sha)                               # a branch
    refused([dict(lock[0], version=f"{new}.{host.stated[old]}")], sha)                              # another tree
    refused([dict(lock[0], version=f"{'0' * 40}.{host.stated[new]}")], sha)                         # no such commit
    refused([{**lock[0], "name": "acme/other"}], sha)                                               # not a named repository
    host.archives[new] = host.archives[old]                                                         # older copy, with its own hash
    refused(host.pin(new)[0], host.pin(new)[1], InstallRefused)


@pytest.mark.parametrize("name, kind", [("d/../x", tarfile.REGTYPE), ("d/l", tarfile.SYMTYPE), ("/abs", tarfile.REGTYPE),
                                        ("d/.git/config", tarfile.REGTYPE), ("d/dev", tarfile.CHRTYPE), (None, None)])
def test_an_archive_with_anything_but_plain_files_is_refused(name, kind):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        if name:
            m = tarfile.TarInfo(name)
            m.type, m.linkname = kind, "/etc/passwd"
            t.addfile(m)
    with pytest.raises(InstallRefused):
        archive_files(buf.getvalue())


def test_the_organisation_and_the_source_name_the_same_repositories(proposed_registry, host, tmp_path):
    with pytest.raises(PolicyDenied):
        _controller(proposed_registry, host, tmp_path, org=replace(ORG, source_repositories=frozenset()))
    for bad in (["a"], ["a/b/c"], ["a/.."], ["a/b", "A/b"]):
        with pytest.raises(ValidationError):
            GithubArchives(bad)


# ------------------------------------------------------------------ the verifier's test command
RUN = """#!/bin/sh
f=
[ "$(cat "$ASMH_TEST_DATA/0/a")" = 1 ] || f='<failure message="no data"/>'
touch "$ASMH_TEST_DATA/0/w" 2>/dev/null && f='<failure message="writable"/>'
echo "<testsuite name=\\"s\\"><testcase classname=\\"s\\" name=\\"data\\">$f</testcase></testsuite>" > "$ASMH_BUILD_OUT/junit.xml"
"""


@needs_native
def test_only_the_test_command_sees_the_archive_read_only(proposed_registry, host, tmp_path):
    w, ctl = _controller(proposed_registry, host, tmp_path)
    lock, sha = host.pin(host.commit({"a": "1"}))
    aid = _admit(w, ctl, lock, sha)
    build = "#!/bin/sh\nset -eu\n[ ! -e /test-data ] && [ -z \"${ASMH_TEST_DATA:-}\" ]\n" + (NV.TTH.SAMPLE / "build.sh").read_text()
    install = "#!/bin/sh\nset -eu\n[ ! -e /test-data ]\n" + (NV.TTH.SAMPLE / "install.sh").read_text()
    repo, commit = NV._commit(tmp_path, {"build.sh": build, "install.sh": install, "run-tests.sh": RUN})
    native = native_plan(dict(NV.PRODUCT, native=dict(NV.NATIVE, test_archives=[aid])), 2)
    fc = freeze(repo, commit, tmp_path / "snap")
    with NativeToolchain(place_archive=ctl.place).open(fc, native) as s:
        ok, why, _ = s.build()
        assert ok, why
        got = s.own_tests()
        assert got[0] == "PASS" and got[3]["test_archives"] == [aid], got
        assert not list((s._sb._work / "prefix").rglob("a"))                                      # not in the installed product
    ctl.revoke(aid, reason="withdrawn", by={**OWNER, "role": "owner"})
    for tool in (NativeToolchain(place_archive=ctl.place), NativeToolchain()):                    # revoked; no controller
        with tool.open(fc, native) as s:
            assert s.build()[0] and s.own_tests()[:2] == ("UNVERIFIABLE", "NOT_RUN")


def test_the_control_plane_composes_the_controller_and_hands_its_placement_to_the_verifier(base_registry, host, tmp_path, monkeypatch):
    from asmh.sched.composition import ControlPlane
    from tests.dev.test_dep_controller import ORG as PYPI_ORG, Registry as Pypi
    cp = ControlPlane.__new__(ControlPlane)
    w, base = _controller(base_registry, host, tmp_path)
    cp.deployed_phase, cp.approvals, cp.clock = 2, w.svc, SimpleNamespace(dt=w.clock)
    cp._dependencies, cp._source_archives, cp.__dict__["engine"] = {}, {}, w.engine
    assert cp.source_archive_place(PRJ) is None
    with pytest.raises(ValidationError, match="no dependency controller"):
        cp.source_archives(PRJ, registry=base.registry, org=ORG, wheelhouse=tmp_path / "x")
    cp._dependencies[PRJ] = base
    ctl = cp.source_archives(PRJ, registry=base.registry, org=ORG, wheelhouse=tmp_path / "x")
    assert cp.source_archive_place(PRJ) == ctl.place and ctl.pep is base.pep
    cp.deployed_phase = 1
    with pytest.raises(ValidationError, match="phase 2"):
        cp.source_archives("prj_other", registry=base.registry, org=ORG, wheelhouse=tmp_path / "x")
