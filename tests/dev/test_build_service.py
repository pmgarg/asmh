"""S4.1.1 (FR-RL-02): a release file comes only from the build service, from the head of the release branch, with provenance, SBOM and
vulnerability report over its exact bytes. The processes, the container, the scanners and the signatures are the real ones (release_world)."""
import base64
import dataclasses
import io
import json
import tarfile
from datetime import datetime, timezone

import pytest

from asmh.core.api import Conflict, PolicyDenied, ValidationError, bytes_digest, record_digest
from asmh.release import bundle, scanners
from asmh.release.build_service import WORKFLOW, workflow
from asmh.release.deploy_verifier import CHECKS, signed_checks
from asmh.release.model import manifest_of
from asmh.release.statements import PROVENANCE, SBOM, VULNERABILITIES, sbom_invocation, subject_digests
from asmh.thread.api import EvidenceRejected
from tests.dev import release_world as W


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    at = tmp_path_factory.mktemp("rel")
    zones = W.Zones(at, W.Product(at))
    yield zones
    zones.close()


@pytest.fixture(scope="module")
def built(world):
    commit = world.product.commit("1")
    return commit, world.service.build(world.product.composition(commit), W.MANIFEST)


@W.needs_build
def test_every_released_file_has_provenance_sbom_and_report_of_its_exact_bytes(world, built):
    """AT-FR-RL-02: provenance and SBOM whose subject digest equals the artifact digest."""
    commit, got = built
    (a,) = got.artifacts
    data = world.store.get(a.digest)
    assert bytes_digest(data) == a.digest
    prov, sbom, vuln = (world.records.statement(json.loads(world.store.get(r)), W.PROJECT) for r in (a.provenance_ref, a.sbom_ref, a.vuln_ref))
    assert [(s["predicateType"], subject_digests(s)) for s in (prov, sbom, vuln)] == [(k, [a.digest]) for k in (PROVENANCE, SBOM, VULNERABILITIES)]
    definition, run = prov["predicate"]["buildDefinition"], prov["predicate"]["runDetails"]
    assert definition["externalParameters"] == {"workflow": {"repository": W.SOURCE_URI, "path": WORKFLOW, "digest": workflow()[1]}}
    assert definition["resolvedDependencies"][0]["digest"]["gitCommit"] == commit == got.source_commit
    assert definition["resolvedDependencies"][1]["digest"]["sha256"] == record_digest(W.MANIFEST)[7:]
    assert run["builder"]["id"] == W.BUILDER_ID and run["metadata"]["invocationId"] == got.invocation_id == sbom_invocation(sbom["predicate"])
    assert [(c["name"], c["version"]) for c in sbom["predicate"]["components"]] == [("greeting", "1.0.0")]
    assert vuln["predicate"]["scanner"]["db"]["version"] == scanners.database(scanners.database_root()).updated_at
    # what runs is what was built from the commit: the file holds the commit's files, the build result and the admitted package
    files = tarfile.open(fileobj=io.BytesIO(data))
    names = files.getnames()
    assert b"greeting 1.0.0" in files.extractfile(bundle.NOTICE).read()                                       # AT-FR-AD-05
    assert {"src/install.sh", "artifact/shop.tar.gz", "deps/0/greeting.py", "release.json", "runtime-manifest.json"} <= set(names)


@W.needs_build
def test_what_the_build_service_signs_is_what_the_deployment_verifier_asks_for(world, built):
    """The two sides of FR-RL-02 and FR-RL-03 meet: a real build passes every check that rests on its statements."""
    commit, got = built
    m = manifest_of("rel_1", "shop 1", world.product.composition(commit), got, {"version": 1, "digest": record_digest(W.MANIFEST)})
    trust = {"source_repository": W.SOURCE_URI, "release_branch": "main", "workflow": {"path": WORKFLOW, "digest": workflow()[1]},
             "builders": [{"builder_id": W.BUILDER_ID, "signing_identity": "asmh-build-service", "build_type": workflow()[0]["build_type"], "level": 2}]}
    held = {}

    def step(name, holds):
        held[name] = holds()
    signed_checks(m, trust, W.TRUST, world.records, lambda ref: json.loads(world.store.get(ref)), lambda a: a["vuln_ref"], datetime.now(timezone.utc),
                  "PRODUCTION", step)
    fresh = held.pop("vulnerabilities.fresh")                      # says how old this machine's database is, not whether the build is right
    assert fresh is None or "the database is of" in fresh
    assert set(held.values()) == {None}, held
    assert {*held, "vulnerabilities.fresh"} == {c for c in CHECKS if c.startswith(("signature.", "provenance.", "sbom.", "vulnerabilities."))}


@W.needs_build
def test_the_same_commit_gives_the_same_bytes_and_another_build_is_another_invocation(world, built):
    commit, got = built
    again = world.service.build(world.product.composition(commit), W.MANIFEST)
    assert again.artifacts[0].digest == got.artifacts[0].digest and again.invocation_id != got.invocation_id


@W.needs_build
def test_only_the_head_of_the_release_branch_is_built(world, built, tmp_path):
    """A-R2-2: a candidate that was not merged, or a head that is no longer one, never ships."""
    commit, _ = built
    W.git(world.product.work, "checkout", "-q", "-b", "candidate")
    (world.product.work / "x").write_text("x")
    W.git(world.product.work, "add", "-A")
    W.git(world.product.work, "commit", "-q", "-m", "x")
    other = W.git(world.product.work, "rev-parse", "HEAD")
    W.git(world.product.work, "push", "-q", str(world.product.host), "candidate")
    W.git(world.product.work, "checkout", "-q", "main")
    with pytest.raises(Conflict, match="not the head of main"):
        world.service.build(world.product.composition(other), W.MANIFEST)


@W.needs_build
def test_an_answer_or_a_record_that_is_not_about_these_bytes_is_not_kept(world, built):
    commit, got = built
    a = got.artifacts[0]
    report = json.loads(world.store.get(a.vuln_ref))
    with pytest.raises(ValidationError, match="not about"):
        world.service._kept(W.PROJECT, "sha256:" + "0" * 64, "vulnerabilities", report)
    with pytest.raises(ValidationError, match="not about"):                     # the SBOM in the report's place
        world.service._kept(W.PROJECT, a.digest, "vulnerabilities", json.loads(world.store.get(a.sbom_ref)))
    changed = dict(report, payload=base64.b64encode(base64.b64decode(report["payload"]).replace(b"scan_", b"scam_")).decode())
    with pytest.raises(EvidenceRejected, match="signature"):
        world.service._kept(W.PROJECT, a.digest, "vulnerabilities", changed)
    with pytest.raises(EvidenceRejected, match="key"):
        world.records.statement(report, "prj_01J00000000000000000000002")
    with pytest.raises(ValidationError, match="composed with"):
        world.service.build(dataclasses.replace(world.product.composition(commit), dependency_lock={}), W.MANIFEST)


@W.needs_build
def test_a_rescan_is_a_new_report_of_a_file_this_service_built(world, built):
    a = built[1].artifacts[0]
    ref = world.service.rescan(W.PROJECT, a.digest)
    assert ref != a.vuln_ref and subject_digests(world.open(ref)) == [a.digest]
    with pytest.raises(ValidationError, match="built no"):
        world.service.rescan(W.PROJECT, "sha256:" + "0" * 64)
    with pytest.raises(PolicyDenied, match="builds nothing"):
        world.service._ask("rescan", project_id="prj_01J00000000000000000000009", digest=a.digest)
    for bad in ("../../config", None, "sha256:" + "/" * 64):
        with pytest.raises(ValidationError, match="built no"):
            world.service._ask("rescan", project_id=W.PROJECT, digest=bad)


@W.needs_build
def test_a_known_vulnerability_is_in_the_report_and_an_undeclared_package_ends_the_build(world):
    commit = world.product.commit("2", package=("jinja2", "2.10"))
    a = world.service.build(world.product.composition(commit), W.MANIFEST).artifacts[0]
    found = world.open(a.vuln_ref)["predicate"]["scanner"]["result"]["findings"]
    assert {"id": "CVE-2019-10906", "package": "jinja2", "version": "2.10", "severity": "HIGH", "fixed_in": "2.10.1"} in found
    smuggled = world.product.commit("3", files={"shop/requests-2.19.0.dist-info/METADATA": "Metadata-Version: 2.1\nName: requests\nVersion: 2.19.0\n"})
    with pytest.raises(ValidationError, match="pkg:pypi/requests@2.19.0, which the commit does not declare"):
        world.service.build(world.product.composition(smuggled), W.MANIFEST)
    W.git(world.product.work, "rm", "-rq", "shop/requests-2.19.0.dist-info")


@W.needs_build
def test_wheels_other_than_the_commit_lists_and_a_failing_build_command_are_refused(world, monkeypatch):
    commit = world.product.commit("4")
    entry, _data = world.product.wheels[next(reversed(world.product.wheels))]
    other = W.wheel(entry[0], entry[1], {"greeting.py": "TEXT = 'other'\n"})
    monkeypatch.setitem(world.product.wheels, next(reversed(world.product.wheels)), (entry, other))
    with pytest.raises(ValidationError, match="no artifact with the admitted hash"):
        world.service.build(world.product.composition(commit), W.MANIFEST)
    monkeypatch.undo()
    broken = dict(W.MANIFEST, build={"command": ["sh", "-c", "exit 3"], "artifact": "dist/shop.tar.gz"})
    with pytest.raises(ValidationError, match="build command failed"):
        world.service.build(world.product.composition(commit), broken)


def test_a_release_file_is_opened_only_as_the_bytes_its_digest_names(tmp_path):
    tree = tmp_path / "t"
    (tree / "artifact").mkdir(parents=True)
    (tree / "artifact" / "a").write_bytes(b"x")
    bundle.described(tree, {"artifact": {"name": "a", "digest": bytes_digest(b"x")}}, W.MANIFEST)
    digest = bundle.pack(tree, tmp_path / "r.tar")
    data = (tmp_path / "r.tar").read_bytes()
    assert bundle.opened(data, digest, tmp_path / "ok").artifact.read_bytes() == b"x"
    with pytest.raises(ValidationError, match="not the bytes"):
        bundle.opened(data + b"\0", digest, tmp_path / "no")
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as t:
        t.addfile(tarfile.TarInfo("../out"), io.BytesIO())
    with pytest.raises(ValidationError, match="cannot be unpacked"):
        bundle.opened(out.getvalue(), bytes_digest(out.getvalue()), tmp_path / "escape")
