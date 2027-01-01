"""S2.1.1 (FR-RU-01; LLD C08.1) through the deployment's own composition root (asmh.evals.deployment.production_verification_plane_of): the
plane it returns runs a repository's discovered commands with the pinned Python and C++ discovery toolchains, without a caller naming them.

What it trusts: the image or rootfs the deployment's host holds under the pinned recipe's name; its content id is written into the index
record. A repository can write neither. Probed: an image that is not there (absent), a microVM deployment without a rootfs, with a path
that holds nothing (empty) and without KVM, a language no toolchain is built for, the later return of an image, a direct call of
verification_plane (the alternate path). In each case the failure is named, no command counts, and the verifier's own executor runs none.

No KVM here: the microVM legs prove which executor, rootfs and isolation class the deployment composes. The boot is replaced by the
container executor for one leg, under the microVM's identity; the real boot is kvm_repo_discovery.py."""
from __future__ import annotations

from pathlib import Path

import pytest

from asmh.core.api import InMemoryStateStore, thaw
from asmh.evals import deployment as D
from asmh.sched.integration.plane import verification_plane
from asmh.sched.phase2_repo import INDEX_RECORD
from asmh.verify import discovery_toolchains as DT
from asmh.verify import microvm as MV
from asmh.verify.native_verify import NATIVE_IMAGE
from asmh.verify.service import DockerExecutor
from tests.dev import test_integration_flow as IF
from tests.dev.discovery_world import ROOT, python_image
from tests.dev.repo_fixture import make_repo
from tests.dev.test_at_production_root import _qa_key, _register
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_p2_discovery_eval import CMAKE, PKG
from tests.dev.test_phase2_repo import baseline
from tests.dev.test_verification_plane import _ports

ORDER = {"INSTALL": 0, "BUILD": 1, "TEST": 2}


class Own(DockerExecutor):
    """The verifier's own container executor; it must never run a repository's commands."""
    def build(self, workspace, command, timeout_s, out=None):
        raise AssertionError("the verifier's own image ran a discovered command")


@pytest.fixture
def deploy(tmp_path, producer, verifier, monkeypatch):  # noqa: F811
    from asmh.verify.api import register_entry
    python_image()
    for env, _recipe in DT.ROOTFS_ENV.values():
        monkeypatch.delenv(env, raising=False)
    _priv, pub = _qa_key(tmp_path)
    reg = _register(tmp_path / "qa.json", [register_entry(pub, "qa-person", use="QUALIFIED", registered_by="olivia", now="2026-12-19T00:00:00Z")])
    made = []

    def make(files, executor=None, direct=False, **kw):
        n = tmp_path / f"d{len(made)}"
        n.mkdir()
        store = InMemoryStateStore()
        ev = IF.Evidence(producer, verifier, n)
        made.append((ev, store))
        p = IF.Platform(store, evidence=ev, deployed_phase=2)
        IF.to_implementation(p)
        repo = n / "product"
        commit = make_repo(repo, files)
        ports = _ports(p, ev, n, executor=executor or Own(), system_repo_of=lambda _pid: repo)
        if direct:
            plane = verification_plane(p.cp, p.prj, **ports)
        else:
            ports.pop("qa_signers")
            plane = D.production_verification_plane_of(p.cp, qa_signers=D.ProtectedQaSigners(reg, checkout=ROOT), **kw, **ports)(p.prj)
        baseline(p, repo, commit, 1)

        def step():
            acts = [a for a in plane.workers()["verification"](p.prj) if a["action"].startswith("REPOSITORY")]
            return acts, thaw(p.listing(f"record:{INDEX_RECORD}")[0].data)
        return plane, step, commit
    yield make
    for ev, store in made:
        ev.close()
        store.close()


def ran(plane, d, commit):
    """What the plane's own runner answers for the recorded commands (a container is no sandbox: the record itself says REFUSED)."""
    cmds = sorted((c for c in d["discovery"]["commands"] if c["kind"] in ORDER), key=lambda c: ORDER[c["kind"]])
    assert cmds and {c["status"] for c in cmds} == {"REFUSED"}
    got = plane.repository.runner.run_all([c["argv"] for c in cmds], cwd=str(plane.repository._root(commit)), commit=commit, timeout_s=300)
    return [(" ".join(c["argv"]), o.exit_code, o.log_tail) for c, o in zip(cmds, got)]


@pytest.mark.parametrize("files,kind,image,direct", [(PKG, "python", DT.PYTHON_DISCOVERY_IMAGE, False), (CMAKE, "cxx", NATIVE_IMAGE, False),
                                                     (PKG, "python", DT.PYTHON_DISCOVERY_IMAGE, True)], ids=["python", "cxx", "alternate-path"])
def test_the_deployed_plane_runs_a_repositorys_commands_in_its_pinned_toolchain(deploy, files, kind, image, direct):   # FR-RU-01
    plane, step, commit = deploy(files, direct=direct)
    acts, d = step()
    assert acts == [{"action": "REPOSITORY_INDEXED", "commit": commit}] and d["coverage"]["ratio"] == 1.0
    assert d["toolchain"] == {"kind": kind, "image": image, "image_id": DockerExecutor(image=image).identity()["image_id"],
                              "isolation": "CONTAINER_NOT_MICROVM"}
    got = ran(plane, d, commit)
    assert len(got) >= 3 and [x for x in got if x[1] != 0] == []


def test_a_missing_image_is_a_named_failure_and_the_commands_are_tried_once_it_is_there(deploy, monkeypatch):
    monkeypatch.setattr(DT, "PYTHON_DISCOVERY_IMAGE", "asmh-no-such-image:dev")
    plane, step, commit = deploy(PKG)
    acts, d = step()
    assert acts[0]["action"] == "REPOSITORY_INDEXED" and "asmh-no-such-image:dev unavailable" in acts[0]["discovery"]
    assert d["toolchain"]["kind"] == "python" and "asmh-no-such-image:dev unavailable" in d["toolchain"]["unavailable"]
    assert {(c["status"], c["evidence"]["reason"].split(":")[0]) for c in d["discovery"]["commands"] if c["kind"] in ORDER} == {
        ("REFUSED", "toolchain unavailable")}
    assert any("their toolchain is unavailable" in x for x in d["discovery"]["problems"])
    assert plane.repository.current()[2] is None                               # the index itself stands
    assert step()[0] == []                                                     # still away: recorded once, no busy loop
    plane.repository.runner.toolchains["python"].image = python_image()
    acts, d = step()
    assert acts == [{"action": "REPOSITORY_INDEXED", "commit": commit}] and "unavailable" not in d["toolchain"]
    assert step()[0] == []


def test_a_language_without_a_toolchain_is_named(deploy):
    _plane, step, _c = deploy({"package.json": '{"name": "a", "scripts": {"test": "node --test"}}', "a.js": "export const a = 1;\n"})
    acts, d = step()
    assert acts[0]["discovery"] == d["toolchain"]["unavailable"] == "this deployment has no node discovery toolchain"


def test_a_microvm_deployment_composes_microvm_toolchains_and_never_a_container(deploy, tmp_path, monkeypatch):
    own = MV.FirecrackerExecutor(tmp_path / "artefacts", tmp_path / "rootfs.ext4", tmp_path / "vm")
    there = tmp_path / "repo-rootfs.ext4"
    there.write_bytes(b"x")
    monkeypatch.setenv("ASMH_REPO_ROOTFS", str(tmp_path / "nothing.ext4"))
    plane, step, _c = deploy(PKG, executor=own, discovery_rootfs={"python": there})
    tools = plane.repository.runner.toolchains
    ex = tools["python"]
    assert type(ex) is MV.FirecrackerExecutor and (ex.artefacts, ex.trial_rootfs) == (own.artefacts, there) and ex.work != own.work
    assert "no cxx discovery rootfs" in str(tools["cxx"]) and "ASMH_REPO_CXX_ROOTFS" in str(tools["cxx"])
    monkeypatch.setattr(ex, "_check_host", lambda: (_ for _ in ()).throw(MV.ExecutorUnavailable("microVM executor: /dev/kvm is not available")))
    acts, d = step()                                                           # ABSENT: no KVM
    assert "/dev/kvm is not available" in acts[0]["discovery"] and {c["status"] for c in d["discovery"]["commands"]} == {"REFUSED"}
    # ABSENT rootfs, then a path that holds none: named, and no container is used instead
    _p, step, _c = deploy(CMAKE, executor=own)
    assert "no cxx discovery rootfs" in step()[0][0]["discovery"]
    monkeypatch.setattr(MV.FirecrackerExecutor, "_check_host", lambda self: None)
    _p, step, _c = deploy(PKG, executor=own)
    assert "nothing.ext4 missing" in step()[0][0]["discovery"]


@pytest.mark.parametrize("files,kind,image", [(PKG, "python", DT.PYTHON_DISCOVERY_IMAGE), (CMAKE, "cxx", NATIVE_IMAGE)], ids=["python", "cxx"])
def test_the_microvm_toolchain_of_the_deployment_is_the_one_that_validates(deploy, tmp_path, monkeypatch, files, kind, image):
    """The boot stands in (a container under the microVM's identity): what is proved is that the deployment's record says VALIDATED only
    through the microVM executor of the right rootfs."""
    used = []
    rootfs = {k: tmp_path / f"{k}.ext4" for k in ("python", "cxx")}
    own = MV.FirecrackerExecutor(tmp_path / "artefacts", tmp_path / "rootfs.ext4", tmp_path / "vm")

    def build(self, workspace, command, timeout_s, out=None):
        used.append(self.trial_rootfs)
        return DockerExecutor(image=image).build(Path(workspace), command, timeout_s, out)
    monkeypatch.setattr(MV.FirecrackerExecutor, "identity", lambda self: {"executor": "firecracker", "isolation": "MICROVM",
                                                                         "trial_rootfs": f"digest of {self.trial_rootfs.name}"})
    monkeypatch.setattr(MV.FirecrackerExecutor, "build", build)
    monkeypatch.setattr(MV.FirecrackerExecutor, "release", lambda self, out: DockerExecutor(image=image).release(out))
    _plane, step, _c = deploy(files, executor=own, discovery_rootfs=rootfs)
    _acts, d = step()
    cmds = [c for c in d["discovery"]["commands"] if c["kind"] in ORDER]
    assert {c["status"] for c in cmds} == {"VALIDATED"} and {c["evidence"]["isolation"] for c in cmds} == {"MICROVM"}, cmds
    assert used == [rootfs[kind]] and d["toolchain"] == {"kind": kind, "trial_rootfs": f"digest of {kind}.ext4", "isolation": "MICROVM"}
