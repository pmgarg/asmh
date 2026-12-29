"""CR-0130 (PROPOSED: these tests count for no acceptance before the owner approves it). AT-FR-RL-02 with the build service as a zone of its own (S4.1.1;
asmh/release/build_service.py BuilderDesk, asmh/security/signer_deploy.py): it holds no key and no certificate of the signer in a file, opens a session with the
signer for each signature, and builds for a session of the control plane alone.

Real: the signer's service, the build service, the build in its container, the scanners, the signatures. Both run under this test's own user; that another user
is refused is shown with other uids in the configuration here, and with real users in tests/dev/test_release_zones_users.py.
Trusts: the kernel's word about who calls, root's file of the zones, the pinned scanners. Probed: the control plane's user, the verification controller's and a
computer without a builder's account asking for the builder's certificate; a session of another project; a certificate after its session; a call that names another
project; no commit, another commit, a cut pack, a pack beside a repository."""
from __future__ import annotations

import base64
import io
import itertools
import json
import os
import pwd
import shutil
import socket
import tarfile
import tempfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.core.api import PolicyDenied, Unavailable, ValidationError
from asmh.release import scanners
from asmh.release.api import BUILD_IDENTITY, BuilderDesk, BuildRecords, zoned_build
from asmh.release.build_service import Builder, _unpacked_commits
from asmh.security import zones
from asmh.security.api import CallClient, LiveKeyRegister, ServiceSession
from asmh.security.signer_deploy import SignerSessions
from asmh.verify.api import commit_pack
from tests.dev import release_world as W
from tests.dev import source_words
from tests.dev import zone_services as Z
from tests.dev.owner_signing import owner_key

OTHER = "prj_01J00000000000000000000002"


def _signer(path, builder_uid):
    mine, me = zones.deployment(path)["signer"], os.geteuid()
    return SignerSessions(Path(mine["state"]), W.TRUST, uid=me, controller_uid=me, builder_uid=builder_uid, socket_path=Path(mine["socket"]), register=Path(mine["register"]))


@pytest.fixture(scope="module")
def zone(tmp_path_factory):
    root, at = Path(tempfile.mkdtemp(prefix="bz-")), tmp_path_factory.mktemp("bz")
    path = Z.deployment(root)
    (root / "w").mkdir(mode=0o700)
    doc = json.loads(path.read_text())
    doc["builder"] = {"user": pwd.getpwuid(os.geteuid()).pw_name, "state": str(root / "w"), "socket": str(root / "w.sock"), "builder_id": W.BUILDER_ID,
                      "database": str(scanners.database_root()), "projects": {p: {"source": W.SOURCE_URI, "branch": "main"} for p in (W.PROJECT, OTHER)}}
    path.write_text(json.dumps(doc))
    signer = _signer(path, os.geteuid())
    desk = BuilderDesk(lambda: zones.deployment(path))
    product = W.Product(at)
    register = Path(doc["signer"]["register"])

    def keys():
        d = json.loads(register.read_text())
        return d["keys"] if isinstance(d, dict) else d
    records, store = BuildRecords(W.TRUST, LiveKeyRegister(keys), require_project_keys=True), W.ArtifactStore(at / "artifacts")
    versions, state = itertools.count(1), root / "w" / "sources.json"
    number = "hst_" + "5" * 32                                    # as the service makes it before the first release (test_source_proof.py); here known beforehand
    state.write_text(json.dumps({"projects": {}, "open": {f"{W.PROJECT} main {W.SOURCE_URI}": number}}))

    def begun(commit):
        said = source_words.baseline(commit, next(versions))
        return {**said, "history": source_words.begin(number, said["trust"]["record"])}

    def service(commit=None, **kw):
        """`commit`: the owner signs it as the source baseline, each one under the next version of the trust record."""
        got = zoned_build(W.PROJECT, deployment=lambda: zones.deployment(path), store=store, records=records, repository=product.host, install=product.install, **kw)
        got.proof = None if commit is None else lambda said=begun(commit): said
        return got
    yield SimpleNamespace(root=root, path=path, doc=lambda: zones.deployment(path), signer=signer, desk=desk, product=product, records=records, store=store,
                          service=service)
    desk.close()
    signer.close()
    shutil.rmtree(root)


@W.needs_build
def test_a_release_is_built_and_signed_for_a_session_and_no_key_lies_in_a_file(zone):
    """AT-FR-RL-02. The records verify with the keys that the signer publishes; the signer counts each signature as the builder's."""
    commit = zone.product.commit("1")
    service = zone.service(commit)
    got = service.build(zone.product.composition(commit), W.MANIFEST)
    (a,) = got.artifacts
    assert got.source_commit == commit and service.file(a.digest)
    source = zone.records.statement(json.loads(zone.store.get(a.provenance_ref)), W.PROJECT)["predicate"]["buildDefinition"]["resolvedDependencies"][0]["digest"]
    assert source["gitCommit"] == commit
    assert service.rescan(W.PROJECT, a.digest) != a.vuln_ref
    s = ServiceSession("signer", {"build": W.PROJECT}, doc=zone.doc())
    try:
        assert list(s.answer["clients"]) == [BUILD_IDENTITY] and s.answer["keys"] is None
        signed = {who.split("@")[0]: n for by in s.status()["signed"].values() for who, n in by.items()}
        assert set(signed) == {BUILD_IDENTITY} and sum(n for by in s.status()["signed"].values() for n in by.values()) == 4
    finally:
        s.close()
    held = [p for p in (zone.root / "w").rglob("*") if p.is_file() and b"PRIVATE KEY" in p.read_bytes()]
    assert {p.relative_to(zone.root / "w").parts[0] for p in held} <= {"ca"}                             # its own, for the control plane's certificates
    # the way it was before, whose configuration names a repository, takes no pack, and this one builds nothing without a pack
    with pytest.raises(ValidationError, match="is handed over"):
        service._ask("build", project_id=W.PROJECT, commit=commit, runtime_manifest=W.MANIFEST, wheels={})
    with pytest.raises(ValidationError, match="itself"):
        Builder.build(SimpleNamespace(_project=lambda _p: {"repository": "x"}), project_id=W.PROJECT, commit=commit, runtime_manifest={}, wheels={}, pack="")


@W.needs_build
def test_the_products_own_build_script_reaches_neither_the_signer_nor_a_key(zone):
    """NFR-SE-08, FR-RL-05: the build script is code of the candidate. It looks for all that would give it a signature and writes down what it found.
    (GPG_KEY of the image is the public name of who released Python.)"""
    host, port = zone.signer.tls.address
    places = [str(zone.root), str(zone.root / "w"), zone.doc()["signer"]["socket"], zone.doc()["builder"]["socket"], "/var/run/docker.sock", "/run/docker.sock"]
    assert all(map(os.path.exists, places[:4]))                                          # they are there for who runs on this computer
    socket.create_connection((host, port), 2).close()
    script = W.BUILD + f"""python3 - <<'END' > "$ASMH_BUILD_OUT/dist/found.json"
import json, os, socket
found = [p for p in {places!r} if os.path.exists(p)]
for where in (({host!r}, {port}), ("172.17.0.1", {port}), ("1.1.1.1", 443)):
    try:
        socket.create_connection(where, 2).close()
        found.append(list(where))
    except OSError:
        pass
found += [k for k in os.environ if k != "GPG_KEY" and any(w in k.upper() for w in ("KEY", "TOKEN", "SECRET", "CERT"))]
for d, _dirs, files in os.walk("/"):
    if not d.startswith(("/proc", "/sys", "/usr", "/etc/ssl")):
        found += [d + "/" + f for f in files if f in ("zones.json", "client.json", "ca.key") or f.endswith(".pem")]
print(json.dumps({{"looked": True, "found": found}}))
END
tar -czf "$ASMH_BUILD_OUT/dist/shop.tar.gz" -C "$ASMH_BUILD_OUT/dist" found.json
"""
    commit = zone.product.commit("spy", files={"build.sh": script})
    service = zone.service(commit)
    (a,) = service.build(zone.product.composition(commit), W.MANIFEST).artifacts
    with tarfile.open(fileobj=io.BytesIO(service.file(a.digest))) as release:
        built = release.extractfile(next(m for m in release if m.name.endswith("shop.tar.gz"))).read()
    with tarfile.open(fileobj=io.BytesIO(built)) as t:
        assert json.loads(t.extractfile("found.json").read()) == {"looked": True, "found": []}


def test_only_the_builders_user_gets_the_builders_certificate(zone):
    """The signer decides by the kernel's word; the control plane's user, which is this one, asks a signer that knows another builder, or none."""
    signer = zone.signer
    try:
        for builder in (os.geteuid() + 1, None):
            signer._builder_uid = builder
            with pytest.raises(PolicyDenied, match=f"does not sign as {BUILD_IDENTITY}"):
                ServiceSession("signer", {"build": W.PROJECT}, doc=zone.doc())
        signer._builder_uid, signer._uid, signer._controller_uid = os.geteuid(), os.geteuid() + 1, os.geteuid() + 1
        for ask in ({"project": W.PROJECT, "lifecycle": []}, {"project": W.PROJECT, "lifecycle": [W.PROJECT]}):       # nor is the builder anybody else
            with pytest.raises(PolicyDenied, match="does not sign as"):
                ServiceSession("signer", ask, doc=zone.doc())
    finally:
        signer._builder_uid = signer._uid = signer._controller_uid = os.geteuid()
    for ask in ({"build": None}, {"build": ""}, {"build": [W.PROJECT]}, {"build": W.PROJECT, "lifecycle": []}):
        with pytest.raises((PolicyDenied, ValidationError)):
            ServiceSession("signer", ask, doc=zone.doc())
    ServiceSession("signer", {"build": W.PROJECT}, doc=zone.doc()).close()


def test_a_session_builds_for_its_own_project_and_while_it_is_open(zone):
    mine = ServiceSession("builder", {"project": W.PROJECT}, doc=zone.doc())
    client = CallClient(mine)

    def ask(project, name="rescan"):
        return client(name, json.dumps({"project_id": project, "digest": "sha256:" + "0" * 64}).encode())
    with pytest.raises(ValidationError, match="built no"):       # it is asked, and has no such file
        ask(W.PROJECT)
    with pytest.raises(PolicyDenied, match="no open session"):
        ask(OTHER)
    with pytest.raises(ValidationError, match="names no project"):
        client("rescan", b"[]")
    with pytest.raises(ValidationError, match="no call"):
        ask(W.PROJECT, "deploy")
    with pytest.raises(PolicyDenied, match="no build of the project waits"):
        client("sign", json.dumps({"project_id": W.PROJECT, "operation": "bld_" + "0" * 32, "latest": {}}).encode())
    mine.close()
    with pytest.raises((PolicyDenied, Unavailable)):
        ask(W.PROJECT)
    for request in ({"project": "prj_01J00000000000000000000009"}, {"project": None}, {}, {"project": W.PROJECT, "x": 1}):
        with pytest.raises((PolicyDenied, ValidationError)):
            ServiceSession("builder", request, doc=zone.doc())
    zone.desk.desk.uids, was = frozenset({os.geteuid() + 1}), zone.desk.desk.uids
    try:
        with pytest.raises(PolicyDenied, match="opens no session here"):
            ServiceSession("builder", {"project": W.PROJECT}, doc=zone.doc())
    finally:
        zone.desk.desk.uids = was


def signatures(zone):
    s = ServiceSession("signer", {"build": W.PROJECT}, doc=zone.doc())
    try:
        return sum(n for by in s.status()["signed"].values() for n in by.values())
    finally:
        s.close()


def test_a_commit_that_is_only_named_is_not_built_and_nothing_is_signed(zone):
    """FR-RL-02, NFR-SE-09: the control plane's word that a commit is the head of the release branch gives no release. How a merge is shown: test_source_proof.py."""
    accepted = zone.product.commit("accepted")
    unmerged = zone.product.commit("unmerged")
    before = signatures(zone)
    stranger = source_words.baseline(unmerged, 99, key=owner_key("stranger"))
    for proof, why in ((None, "was only named"), ({}, "was only named"), (source_words.baseline(accepted, 99), "not the baseline that the owner authorised"),
                       (stranger, "register|signer|key"), (source_words.baseline(unmerged, 99, source_repository=W.SOURCE_URI + "-fork"), "another repository"),
                       (source_words.baseline(unmerged, 99, project=OTHER), "is for")):
        service = zone.service()
        service.proof = lambda said=proof: said if said is not None else {}
        with pytest.raises(PolicyDenied, match=why):
            service.build(zone.product.composition(unmerged), W.MANIFEST)
    with pytest.raises(PolicyDenied, match="cannot see whether"):                          # a service that was composed without the check
        held, zone.desk.builder.source = zone.desk.builder.source, None
        try:
            zone.service(unmerged).build(zone.product.composition(unmerged), W.MANIFEST)
        finally:
            zone.desk.builder.source = held
    assert signatures(zone) == before


class Asked:
    """STAND-IN of the comparison (its rules: test_source_proof.py), for what the service does around it: nothing is signed before the answer."""

    def __init__(self, refuses=None):
        self.refuses, self.seen, self.stands_on = refuses, [], None

    def asks(self, **about):
        self.seen.append("asked")
        return {"operation": "bld_" + "1" * 32, "repository": about["repository"], "branch": about["branch"]}

    def renewed(self, operation):
        self.seen.append("built")

    def shown(self, operation, latest, *, contains, about=None):
        self.seen.append((operation, dict(latest)))
        self.stands_on = contains
        if self.refuses:
            raise PolicyDenied(self.refuses)


@W.needs_build
def test_nothing_is_signed_before_the_answer_about_the_newest_merge(zone, monkeypatch):
    """CR-0130: "Source authorisation shall be checked against the current authorised baseline or latest settled verified merge at the time of signing." """
    commit, before = zone.product.commit("asked"), signatures(zone)
    answers, counted = [], []

    def newest(question):                                        # the verification controller's answer is made after the build, for this build
        counted.append(signatures(zone))
        answers.append(question)
        return {"answer": question["operation"]}
    for source in (Asked("a merge settled meanwhile"), Asked()):
        monkeypatch.setattr(zone.desk.builder, "source", source)
        service = zone.service(commit)
        with pytest.raises(Unavailable, match="nobody can bring"):
            service.build(zone.product.composition(commit), W.MANIFEST)
        service.newest = newest
        if source.refuses:
            with pytest.raises(PolicyDenied, match="settled meanwhile"):
                service.build(zone.product.composition(commit), W.MANIFEST)
            assert signatures(zone) == before
            with pytest.raises(PolicyDenied, match="no build of the project waits"):         # what was refused once is not asked again
                service._ask("sign", project_id=W.PROJECT, operation="bld_" + "1" * 32, latest={})
        else:
            assert service.build(zone.product.composition(commit), W.MANIFEST).source_commit == commit
        assert source.seen[-3:] == ["asked", "built", ("bld_" + "1" * 32, {"answer": "bld_" + "1" * 32})]
    assert counted == [before] * 2 and signatures(zone) == before + 3
    assert answers[0] == {"operation": "bld_" + "1" * 32, "repository": W.SOURCE_URI, "branch": "main"}
    assert source.stands_on(commit) and source.stands_on(W.git(zone.product.work, "rev-parse", f"{commit}^")) and not source.stands_on("9" * 40)


def test_what_is_built_is_the_commit_that_was_named(zone, tmp_path):
    """The commit's id is over all its content, so a pack cannot carry another one under the same name."""
    first, second = zone.product.commit("7"), zone.product.commit("8")
    pack = base64.b64encode(commit_pack(zone.product.host, first, None)).decode()
    _unpacked_commits(pack, first, "main", tmp_path / "ok")
    for n, (data, commit, why) in enumerate(((pack, second, "refused"), (pack[:400], first, "refused"), ("", first, "refused"), ("?", first, "not base64"),
                                             (pack, first[:12], "full commit id"), (pack, "--all", "full commit id"))):
        with pytest.raises(ValidationError, match=why):
            _unpacked_commits(data, commit, "main", tmp_path / str(n))


def test_a_deployment_that_lets_the_builder_read_the_planes_repository_is_refused(zone, tmp_path):
    doc = zone.doc()
    doc["builder"]["projects"][W.PROJECT]["repository"] = "/tmp/x"
    with pytest.raises(ValidationError, match="reads no repository"):
        BuilderDesk(lambda: doc)
