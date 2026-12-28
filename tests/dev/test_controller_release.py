"""AT-FR-VR-37, AT-FR-RL-02 in the verification controller's service (asmh/verify/controller_release.py): a session about a release installs the
signed build result, and the control plane's word about which file that is decides nothing.

The build service, its signer, the scanners and the sandbox are the real ones (release_world.py). The zone of the verification controller runs under
this test's own user (zone_services.py), and it reads the published keys of the signer that the build service signs with.
Trusts: that register and the trust policy. Probed: another file, another name for it, an older release with its true provenance, an altered and a
wrong record, another manifest, no register, an empty one, a development session."""
from __future__ import annotations

import json
import shutil
import tempfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.core.api import PolicyDenied, ValidationError, new_id
from asmh.release.api import opened
from asmh.security import zones
from asmh.verify.api import ReleaseUnderTest, RemoteProduct
from asmh.verify.service import ExecutorUnavailable
from tests.dev import protected_composition as PC
from tests.dev import release_world as W
from tests.dev import zone_services as Z

RECORD = {"project_id": W.PROJECT, "requirements_digest": "sha256:r", "manifest": W.MANIFEST}


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    at = tmp_path_factory.mktemp("vr")
    product = W.Product(at)
    it = W.Zones(at, product)
    try:
        it.old, it.new = (_built(it, v) for v in ("1", "2"))
        yield it
    finally:
        it.close()


def _built(world, version):
    commit = world.product.commit(version)
    (a,) = world.service.build(world.product.composition(commit), W.MANIFEST).artifacts
    return SimpleNamespace(commit=commit, digest=a.digest, file=world.store.get(a.digest), artifact=a, provenance=json.loads(world.store.get(a.provenance_ref)))


@pytest.fixture
def zone(world, monkeypatch):
    root = Path(tempfile.mkdtemp(prefix="vr-"))                               # short: Unix sockets
    path = Z.deployment(root)
    signer, controller = Z.start_signer(path), Z.start_controller(path)
    controller.key_register = world.register
    monkeypatch.setattr(zones, "DEPLOYMENT", path)
    sz = PC.SignerZone(project=W.PROJECT, operations=new_id("prj"))
    cz = PC.ControllerZone(project=W.PROJECT, signer=sz, harness_version="0.1.0", **Z.under_protocol())
    yield SimpleNamespace(controller=controller, service=cz.service, entries=lambda: [e for e in controller.entries(W.PROJECT) if e["kind"] == "PRODUCT"])
    for x in (cz, sz, controller, signer):
        x.close()
    shutil.rmtree(root, ignore_errors=True)


def run(world, zone, *, commit=None, record=None, packaged=True, **said):
    of = world.new
    release = ReleaseUnderTest(**{"digest": of.digest, "artifact": Path("/nowhere"), "file": of.file, "provenance": of.provenance, **said})
    return RemoteProduct(zone.service).run(world.product.host, commit or of.commit, record or RECORD, None, packaged=packaged, replay=False, judge=None,
                                           browser=False, dependencies=world.product.install, release=release)


@W.needs_build
def test_at_fr_vr_37_the_service_installs_the_release_file(world, zone, tmp_path):
    """The honest case: the build result inside the file starts, and the ledger names the release that the session was about."""
    obs, _verdict, separation, artifact, _log = run(world, zone)
    assert obs["phases"]["START"] == "PASS" and not separation.get("problems"), (obs["phases"], separation)
    assert artifact == opened(world.new.file, world.new.digest, tmp_path / "f").about["artifact"]["digest"]
    (line,) = zone.entries()
    assert (line["release"], line["candidate"], line["counts"]) == (world.new.digest, world.new.commit, False)
    run(world, zone, packaged=False)                                          # the development build beside it is made from the commit
    assert "release" not in zone.entries()[-1] and zone.entries()[-1]["counts"] is True


def altered(envelope):
    return dict(envelope, payload=envelope["payload"][:-8] + "AAAA" + envelope["payload"][-4:])


@W.needs_build
@pytest.mark.parametrize("change, why", [
    (lambda w: {"file": w.old.file}, "provenance is of another file.*named another file|named another file.*provenance is of another file"),
    (lambda w: {"digest": w.old.digest}, "named another file"),
    (lambda w: {"file": w.old.file, "digest": w.old.digest}, "provenance is of another file"),
    (lambda w: {"file": w.old.file, "digest": w.old.digest, "provenance": w.old.provenance}, "built from another commit"),
    (lambda w: {"commit": w.old.commit}, "built from another commit"),
    (lambda w: {"provenance": w.old.provenance}, "another file"),
    (lambda w: {"provenance": altered(w.new.provenance)}, "no provenance of the build service"),
    (lambda w: {"provenance": json.loads(w.store.get(w.new.artifact.sbom_ref))}, "does not say what it was built from"),
    (lambda w: {"record": {**RECORD, "manifest": {**W.MANIFEST, "startup": {"command": ["python", "other.py"], "env": {}}}}}, "another runtime manifest")],
    ids=["other bytes", "other name", "an older file", "an older release", "an older commit", "older provenance", "altered", "an SBOM", "other manifest"])
def test_at_fr_vr_37_what_is_not_the_signed_build_is_not_run(world, zone, change, why):
    with pytest.raises(PolicyDenied, match=why):
        run(world, zone, **change(world))
    assert zone.entries() == []


@W.needs_build
def test_at_fr_vr_37_without_the_signers_keys_no_release_is_known(world, zone, tmp_path):
    zone.controller.key_register = None
    with pytest.raises(ExecutorUnavailable, match="without the signer's key register"):
        run(world, zone)
    zone.controller.key_register = tmp_path / "register.json"
    with pytest.raises(ValidationError, match="key register .* is not there"):
        run(world, zone)
    zone.controller.key_register.write_text("[]")
    with pytest.raises(PolicyDenied, match="no provenance of the build service"):
        run(world, zone)
    assert zone.entries() == []


@W.needs_build
def test_at_fr_vr_37_a_file_without_its_bytes_or_provenance_is_not_asked_for(world, zone):
    for lacking in ({"file": b""}, {"provenance": None}):
        with pytest.raises(ValidationError, match="with its bytes and its signed provenance"):
            run(world, zone, **lacking)
    with pytest.raises(ValidationError, match="installs, and no other"):
        zone.service.job("product", {"repository": "none", "commit": world.new.commit, "record": RECORD, "signed": None, "packaged": False, "replay": False,
                                     "browser": False, "judged": False, "release": {"digest": "", "file": b"", "provenance": {}}})
