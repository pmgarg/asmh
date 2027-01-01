"""Review 15 CP15-07 (FR-RL-01 with A-P17-1, A-R2-4, A-R4-2; LLD C19.5): the production dependency controller,
end to end on real components.

The registry is a real HTTP server speaking the PyPI JSON API (the approved proxy), serving real wheels. The policy
engine is the real one on the signed base bundle. The approval service and its guards run on a real transition engine,
and the separation-of-duties guard refuses the requesting agent. Admission uses the approved admission policy v4. The
installer is the real hash-pinned uv install. Covered: ALLOW; admission ASK (new package) reviewed by a human
security approver and bound to the exact view; policy ASK (high-risk project); and the refusals: DENY facts, a closure
that the wheels' own metadata contradict, a tampered download, facts that changed after the review, a revoked or
expired approval, and an ALLOW that became DENY in the registry before install."""
from __future__ import annotations

import hashlib
import json
import socket
import sys
import threading
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from asmh.core.api import PolicyDenied, ValidationError, thaw
from asmh.core.store import InMemoryStateStore
from asmh.policy.api import PolicyEngine, PolicyEnforcementPoint
from asmh.security.admission import OrgContext
from asmh.security.dep_controller import (DependencyController, PypiRegistry, default_environment, eval_marker,
                                          parse_requirement, satisfies, version_key)
from asmh.security.dep_install import ADMIT_SCOPE, InstallRefused
from asmh.security.dep_sources import GuardedFetcher, RegistrySource
from tests.dev.policy_fixtures import AGENT, PRJ, action_input
from tests.dev.test_approvals import World
from tests.dev.test_dep_install_hashes import run_import, wheel
from tests.dev.test_dependency_admission import DOC

SEC = {"id": "sec", "kind": "human"}


API_HOST, FILES_HOST = "pypi.proxy.test", "files.proxy.test"
PUBLIC = "93.184.215.14"          # a public unicast address: what the approved names resolve to in these tests
DNS = {API_HOST: [PUBLIC], FILES_HOST: [PUBLIC]}
SOURCE = RegistrySource("pypi", "pypi-proxy", f"https://{API_HOST}", (f"{FILES_HOST}:443",), "none")


class Registry:
    """An approved PyPI proxy: /pypi/<name>/json, /pypi/<name>/<version>/json and the files."""

    def __init__(self, root: Path):
        self.root, self.projects, self.blobs, self.provenance, self.redirects = root, {}, {}, {}, {}
        root.mkdir(parents=True, exist_ok=True)
        reg = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                body = reg.route(self.path)
                if isinstance(body, tuple):                    # (status, Location): a redirect
                    self.send_response(body[0])
                    self.send_header("Location", body[1])
                    self.end_headers()
                    return
                if body is None:
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.end_headers()
                self.wfile.write(body)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.port = self.httpd.server_address[1]
        self.url = SOURCE.api
        self.files = "https://" + FILES_HOST
        self.dns = dict(DNS)          # name -> addresses the test resolver answers (the transport, not the policy)
        self.connects: list[tuple[str, int]] = []

    def resolve(self, host, port):
        return list(self.dns.get(host, []))

    def connect(self, addr, port):
        """Every checked address reaches this test server (TLS is the transport's; the checks ran before)."""
        self.connects.append((addr, port))
        return socket.create_connection(("127.0.0.1", self.port), 10)

    def fetcher(self, source=None):
        return GuardedFetcher(source or SOURCE, resolve=self.resolve, connect=self.connect, tls=lambda s, h: s)

    def pypi(self, clock=None, source=None):
        """The approved registry as the controller reaches it: its approved source, through the guarded fetcher."""
        kw = {} if clock is None else {"clock": clock}
        return PypiRegistry(source or SOURCE, fetcher=self.fetcher(source), **kw)

    def add(self, name, ver, code="X = 1\n", requires=(), *, uploaded="2020-01-01T00:00:00Z", vulns=(),
            licence="MIT", serve_bytes=None):
        path, h = wheel(self.root / "src", name, ver, code, requires)
        data = path.read_bytes()
        self.blobs[path.name] = serve_bytes if serve_bytes is not None else data
        f = {"filename": path.name, "packagetype": "bdist_wheel", "digests": {"sha256": h.split(":")[1]},
             "url": f"{self.files}/files/{path.name}", "upload_time_iso_8601": uploaded, "yanked": False}
        self.projects.setdefault(name, {})[ver] = {"file": f, "vulns": list(vulns), "licence": licence}
        return h

    def add_wheel(self, path: Path, *, uploaded="2020-01-01T00:00:00Z", licence="MIT", provenance=None):
        """A prebuilt wheel (e.g. a real PyPI file) and, optionally, its PEP 740 provenance document."""
        name, ver = path.name.split("-")[:2]
        data = path.read_bytes()
        self.blobs[path.name] = data
        f = {"filename": path.name, "packagetype": "bdist_wheel", "digests": {"sha256": hashlib.sha256(data).hexdigest()},
             "url": f"{self.files}/files/{path.name}", "upload_time_iso_8601": uploaded, "yanked": False}
        self.projects.setdefault(name, {})[ver] = {"file": f, "vulns": [], "licence": licence}
        if provenance is not None:
            self.provenance[(name, ver, path.name)] = json.dumps(provenance).encode()

    def route(self, path):
        parts = path.strip("/").split("/")
        if parts[0] in self.redirects:
            return self.redirects[parts[0]]
        if parts[0] == "integrity" and len(parts) == 5:
            return self.provenance.get((parts[1], parts[2], parts[3]))
        if parts[0] == "files":
            return self.blobs.get(parts[1])
        if parts[0] != "pypi" or parts[1] not in self.projects:
            return None
        p = self.projects[parts[1]]
        if len(parts) == 3:
            return json.dumps({"info": {"name": parts[1]}, "releases": {v: [r["file"]] for v, r in p.items()}}).encode()
        r = p.get(parts[2])
        if r is None:
            return None
        return json.dumps({"info": {"name": parts[1], "version": parts[2], "license_expression": r["licence"], **r.get("info", {})},
                           "urls": [r["file"]], "vulnerabilities": r["vulns"]}).encode()

    def close(self):
        self.httpd.shutdown()


ORG = OrgContext(approved_registries={"pypi": frozenset({"pypi-proxy"})}, popular=frozenset({"asmhdemo"}),
                 approved_stack=frozenset({"asmhdemo", "asmhdep"}), no_attestation_ecosystems=frozenset({"pypi"}),
                 registry_sources={"pypi": {"pypi-proxy": SOURCE}})


@pytest.fixture
def env(base_registry, tmp_path):
    store = InMemoryStateStore()
    w = World(store, registry=base_registry)
    pol = PolicyEngine(base_registry, store, clock=w.clock)
    pep = PolicyEnforcementPoint(pol, approvals=w.svc)
    reg = Registry(tmp_path / "registry")
    risk = {"class": "LOW"}

    def policy_input(subject, atype, target, params):
        return action_input(atype, target, dict(params), subject=dict(subject), risk=risk["class"])

    ctl = DependencyController(w.engine, project_id=PRJ, pep=pep, approvals=w.svc,
                               registry=reg.pypi(clock=w.clock), org=ORG,
                               admission_policy=DOC, wheelhouse=tmp_path / "wheelhouse", policy_input=policy_input,
                               clock=w.clock)
    yield ctl, reg, w, risk
    reg.close()


LOCK = [{"name": "asmhdemo", "version": "1.0.0"}, {"name": "asmhdep", "version": "2.0.0"}]


def publish(reg, **kw):
    reg.add("asmhdemo", "1.0.0", "X = 'demo'\n", requires=["asmhdep>=2,<3", 'asmhold==0.1; python_version < "3.8"',
                                                         'asmhextra; extra == "fast"'], **kw)
    reg.add("asmhdep", "2.0.0", "X = 'dep'\n")


def test_the_wheels_this_python_can_import_are_supported():
    """FR-10-2: a stable-ABI wheel (psutil, bcrypt, cryptography) runs on every later Python 3, and so does py3N-none; both copies of
    the rule say so (the second may import nothing)."""
    from asmh.evals.trusted_manifest import _compatible
    from asmh.security.dep_controller import wheel_supported
    m = sys.version_info[1]
    linux = "manylinux_2_17_x86_64.manylinux2014_x86_64"
    for tags, ok in (("cp36-abi3", True), (f"cp3{m}-abi3", True), (f"cp3{m + 1}-abi3", False), (f"cp3{m}-cp3{m}", True),
                     (f"cp3{m - 1}-cp3{m - 1}", False), (f"cp3{m - 1}-none", False), (f"cp3{m}-none", True), ("py3-none", True),
                     ("py2.py3-none", True), ("py30-none", True), (f"py3{m + 1}-none", False), ("py2-none", False), ("cp27-abi3", False),
                     ("pp310-none", False), (f"cp39.cp3{m + 1}-abi3", True), (f"cp3{m}-cp3{m}t", False)):
        name = f"some_pkg-1.0-{tags}-{linux}.whl"
        env_ = {**default_environment(), "python_version": f"3.{m}", "platform_machine": "x86_64"}
        assert wheel_supported(name, env_) is ok, tags
        assert _compatible(f"some_pkg-1.0-{tags}-any.whl") is ok, tags


def test_a_closure_with_a_stable_abi_wheel_is_admitted_and_installed(env, tmp_path):
    ctl, reg, _, _ = env
    publish(reg)
    f = reg.projects["asmhdep"]["2.0.0"]["file"]
    old, new = f["filename"], f["filename"].replace("py3-none-any", "cp39-abi3-manylinux_2_17_x86_64")
    f.update(filename=new, url=f["url"].replace(old, new))
    reg.blobs[new] = reg.blobs[old]
    out = ctl.request(LOCK, root="asmhdemo", subject=AGENT)
    assert out.status == "ADMITTED"
    rep = ctl.install(out.admission_id, tmp_path / "t", subject=AGENT)
    assert {n for n, _, _ in rep.installed} == {"asmhdemo", "asmhdep"} and run_import(tmp_path / "t", "asmhdep") == "dep"


def test_allow_path_controller_to_installed_files(env, tmp_path):
    ctl, reg, w, _ = env
    publish(reg)
    out = ctl.request(LOCK, root="asmhdemo", subject=AGENT)
    assert out.status == "ADMITTED" and out.decision == "ALLOW" and out.approval_id is None
    rep = ctl.install(out.admission_id, tmp_path / "t", subject=AGENT)
    assert {n for n, _, _ in rep.installed} == {"asmhdemo", "asmhdep"}
    assert run_import(tmp_path / "t", "asmhdemo") == "demo" and run_import(tmp_path / "t", "asmhdep") == "dep"
    with w.engine.store.read() as u:
        rec = u.projections.get("record:dependency_admission", out.admission_id).data
    assert rec["view_digest"] == out.view_digest and rec["view"]["closure"][0]["facts"]["downloaded_sha256"]


def test_admission_ask_needs_a_human_review_of_the_exact_view(env, tmp_path):
    ctl, reg, w, _ = env
    publish(reg)
    reg.add("asmhnew", "0.1.0", "X = 'new'\n", uploaded=(w.clock() - timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%SZ"))
    lock = [{"name": "asmhnew", "version": "0.1.0"}]
    out = ctl.request(lock, root="asmhnew", subject=AGENT)
    assert out.status == "APPROVAL_REQUIRED" and any("RISK_SIGNAL" in r for r in out.rules)
    rec = w.svc.record(out.approval_id)
    assert (rec["kind"], rec["required_role"]) == ("ASK", "security_approver")
    assert (rec["scope"]["action"], rec["scope"]["target"], rec["scope"]["params_digest"]) == (*ADMIT_SCOPE,
                                                                                                out.view_digest)
    assert ctl.request(lock, root="asmhnew", subject=AGENT).approval_id == out.approval_id   # one request per view
    with pytest.raises(Exception):                                   # the requesting agent cannot review its own
        w.svc.grant(out.approval_id, {"id": "builder-1", "kind": "agent_role"}, rec["binds_digest"])
    w.svc.grant(out.approval_id, SEC, rec["binds_digest"])
    done = ctl.request(lock, root="asmhnew", subject=AGENT)
    assert done.status == "ADMITTED" and done.decision == "ASK" and done.approval_id == out.approval_id
    rep = ctl.install(done.admission_id, tmp_path / "t", subject=AGENT)
    assert rep.installed[0][0] == "asmhnew" and run_import(tmp_path / "t", "asmhnew") == "new"


def test_a_review_covers_only_the_view_it_saw(env, tmp_path):
    ctl, reg, w, _ = env
    reg.add("asmhnew", "0.1.0", "X = 1\n", uploaded=(w.clock() - timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%SZ"))
    lock = [{"name": "asmhnew", "version": "0.1.0"}]
    out = ctl.request(lock, root="asmhnew", subject=AGENT)
    w.svc.grant(out.approval_id, SEC, w.svc.record(out.approval_id)["binds_digest"])
    aid = ctl.request(lock, root="asmhnew", subject=AGENT).admission_id
    reg.projects["asmhnew"]["0.1.0"]["vulns"] = [{"id": "PYSEC-1", "aliases": []}]     # advisory, severity unknown
    with pytest.raises(InstallRefused, match="view changed"):
        ctl.install(aid, tmp_path / "t", subject=AGENT)
    again = ctl.request(lock, root="asmhnew", subject=AGENT)
    assert again.status == "APPROVAL_REQUIRED" and again.approval_id != out.approval_id
    assert not (tmp_path / "t").exists()


def test_revoked_or_expired_reviews_stop_the_install(env, tmp_path):
    ctl, reg, w, _ = env
    reg.add("asmhnew", "0.1.0", "X = 1\n", uploaded=(w.clock() - timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%SZ"))
    lock = [{"name": "asmhnew", "version": "0.1.0"}]
    out = ctl.request(lock, root="asmhnew", subject=AGENT)
    w.svc.grant(out.approval_id, SEC, w.svc.record(out.approval_id)["binds_digest"])
    aid = ctl.request(lock, root="asmhnew", subject=AGENT).admission_id
    w.clock.now += timedelta(days=2)                                 # past the grant's expiry
    with pytest.raises(InstallRefused, match="expired"):
        ctl.install(aid, tmp_path / "t1", subject=AGENT)
    w.clock.now -= timedelta(days=2)
    w.svc.revoke(out.approval_id, SEC)
    with pytest.raises(InstallRefused, match="not GRANTED"):
        ctl.install(aid, tmp_path / "t2", subject=AGENT)


def test_policy_ask_on_a_high_risk_project(env, tmp_path):
    ctl, reg, w, risk = env
    publish(reg)
    risk["class"] = "HIGH"
    out = ctl.request(LOCK, root="asmhdemo", subject=AGENT)
    assert out.status == "APPROVAL_REQUIRED" and out.rules[0] == "policy:dep.add"
    rec = w.svc.record(out.approval_id)
    assert rec["scope"]["action"] == "dep.add" and rec["required_role"] == "security_approver"
    w.svc.grant(out.approval_id, SEC, rec["binds_digest"])
    done = ctl.request(LOCK, root="asmhdemo", subject=AGENT)
    assert done.status == "ADMITTED"
    with w.engine.store.read() as u:
        assert thaw(u.projections.get("record:dependency_admission", done.admission_id).data["approvals"]) == [
            ["policy", out.approval_id]]
    ctl.install(done.admission_id, tmp_path / "t", subject=AGENT)
    w.svc.revoke(out.approval_id, SEC)
    with pytest.raises(InstallRefused):
        ctl.install(done.admission_id, tmp_path / "t2", subject=AGENT)


@pytest.mark.parametrize("change, match", [
    (lambda reg: reg.projects["asmhdep"]["2.0.0"].update(vulns=[{"id": "MAL-2026-1", "aliases": []}]), "MALICIOUS"),
    (lambda reg: reg.projects["asmhdep"]["2.0.0"].update(
        vulns=[{"id": "GHSA-x", "aliases": [], "severity": "CRITICAL", "fixed_in": ["2.0.1"]}]), "VULNERABLE"),
    (lambda reg: reg.projects["asmhdep"]["2.0.0"].update(licence="AGPL-3.0-only"), "LICENCE"),
])
def test_deny_facts_refuse_and_an_admitted_allow_is_re_decided_at_install(env, tmp_path, change, match):
    ctl, reg, w, _ = env
    publish(reg)
    aid = ctl.request(LOCK, root="asmhdemo", subject=AGENT).admission_id
    change(reg)
    with pytest.raises(InstallRefused, match="re-decided against current registry facts"):
        ctl.install(aid, tmp_path / "t", subject=AGENT)
    with pytest.raises(InstallRefused, match=match):
        ctl.request(LOCK, root="asmhdemo", subject=AGENT)
    assert not (tmp_path / "t").exists()


def test_nonexistent_and_tampered_artifacts_are_denied(env):
    ctl, reg, _, _ = env
    with pytest.raises(InstallRefused, match="NONEXISTENT"):
        ctl.request([{"name": "asmh-hallucinated", "version": "1.0.0"}], root="asmh-hallucinated", subject=AGENT)
    reg.add("asmhdep", "2.0.0", "X = 1\n", serve_bytes=b"not the published wheel")
    with pytest.raises(InstallRefused, match="INTEGRITY_MISMATCH"):
        ctl.request([{"name": "asmhdep", "version": "2.0.0"}], root="asmhdep", subject=AGENT)


def test_the_closure_is_checked_against_the_wheels_own_metadata(env):
    ctl, reg, _, _ = env
    publish(reg)
    reg.add("asmhdep", "3.0.0", "X = 3\n")
    reg.add("asmhother", "1.0.0", "X = 1\n")
    with pytest.raises(InstallRefused, match="not in the locked closure"):
        ctl.request(LOCK[:1], root="asmhdemo", subject=AGENT)
    with pytest.raises(InstallRefused, match="the lock has asmhdep 3.0.0"):
        ctl.request([LOCK[0], {"name": "asmhdep", "version": "3.0.0"}], root="asmhdemo", subject=AGENT)
    with pytest.raises(InstallRefused, match="not required by the root"):
        ctl.request(LOCK + [{"name": "asmhother", "version": "1.0.0"}], root="asmhdemo", subject=AGENT)
    with pytest.raises(PolicyDenied, match="exact version"):
        ctl.request([{"name": "asmhdemo", "version": ">=1"}], root="asmhdemo", subject=AGENT)
    with pytest.raises(ValidationError):
        ctl.request(LOCK + LOCK[:1], root="asmhdemo", subject=AGENT)


def test_the_controller_refuses_an_unapproved_registry(env, tmp_path):
    ctl, reg, w, _ = env
    other = RegistrySource("pypi", "random-mirror", "https://mirror.test", ("mirror.test:443",))
    with pytest.raises(PolicyDenied):
        DependencyController(w.engine, project_id=PRJ, pep=ctl.pep, approvals=w.svc,
                             registry=reg.pypi(source=other), org=ORG, admission_policy=DOC,
                             wheelhouse=tmp_path, policy_input=ctl.policy_input)
    with pytest.raises(ValidationError):
        RegistrySource("pypi", "pypi-proxy", "http://mirror.example", ())


# ------------------------------------------------------------------------------------------------ PEP 440 subset
@pytest.mark.parametrize("v, spec, ok", [
    ("2.0.0", ">=2,<3", True), ("3.0", ">=2,<3", False), ("2.0", "==2.0.0", True), ("2.1.5", "~=2.1", True),
    ("3.0", "~=2.1", False), ("1.4.2", "==1.4.*", True), ("1.5", "==1.4.*", False), ("1.0rc1", "<1.0", True),
    ("1.0.post1", ">1.0", True), ("1.0.dev1", "<1.0a1", True), ("1!0.1", ">99", True), ("2.0", "!=2.0", False),
])
def test_specifiers(v, spec, ok):
    assert satisfies(v, spec) is ok


def test_markers_and_requirements():
    env = default_environment()
    assert eval_marker('python_version < "3.8"', env) is False
    assert eval_marker('python_version >= "3.10" and sys_platform == "linux"', env) is True
    assert eval_marker('(os_name == "nt" or platform_system == "Linux") and extra == "Fast"', {**env, "extra": "fast"})
    with pytest.raises(ValidationError):
        eval_marker('__import__("os") == "x"', env)
    assert parse_requirement("Foo_Bar[x] (>=1,<2) ; extra == 'y'") == ("foo-bar", ">=1,<2", "extra == 'y'")
    with pytest.raises(ValidationError):
        parse_requirement("evil @ https://example.com/evil.whl")
    assert version_key("1.0") == version_key("1.0.0")


def test_withdrawn_advisories_do_not_count_and_unknown_severity_asks(env):
    ctl, reg, w, _ = env
    reg.add("asmhdep", "2.0.0", "X = 1\n", vulns=[{"id": "GHSA-old", "aliases": [], "withdrawn": "2026-01-01"}])
    assert ctl.request([{"name": "asmhdep", "version": "2.0.0"}], root="asmhdep", subject=AGENT).status == "ADMITTED"
    reg.add("asmhnew", "1.0.0", "X = 1\n", vulns=[{"id": "PYSEC-2026-1", "aliases": ["CVE-2026-1"]}])
    out = ctl.request([{"name": "asmhnew", "version": "1.0.0"}], root="asmhnew", subject=AGENT)
    assert out.status == "APPROVAL_REQUIRED" and any("vulnerability data" in r or "UNKNOWN_FACT" in r
                                                     for r in out.rules)
