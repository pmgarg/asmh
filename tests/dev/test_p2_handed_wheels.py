"""V-XDD-02: the verification controller's service took whatever files the trial handed over as the candidate's admitted packages, and signed a PASS
that a made-up package had earned. It is handed the wheels now and unpacks only those the candidate's commit lists by sha256; a package never takes
the place of a module of the product; the source archives a suite was given are named in its result by their git tree."""
from __future__ import annotations

import io
import json
import os
import stat
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.core.api import ValidationError
from asmh.security.api import InstallRefused, folder_tree, place_wheels
from asmh.verify import controller_phase2 as C2, product_deps as PD
from asmh.verify.api import Deployed
from asmh.verify.controller_client import RemoteVerifier
from asmh.verify.env_currency import DEFAULT_LOCKFILE, environment_identity, verification_config
from asmh.verify.service import ExecutorUnavailable
from tests.dev import test_verify_service as TVS
from tests.dev.test_controller_service import PRJ, RUN, TASKS, _publish, verified, zone  # noqa: F401
from tests.dev.test_dep_controller import AGENT, LOCK, env, publish  # noqa: F401
from tests.dev.test_dep_install_hashes import run_import, wheel
from tests.dev.test_verify_service import needs_grader

MUL = "def mul(a, b):\n    return a * b\n"
USES = "from helper import mul  # noqa: F401\n\n\ndef add(a, b):\n    return a + b\n"


def _listed(*wheels) -> str:
    return json.dumps({"format": "asmh-deps/1", "dependencies": [
        {"name": n, "version": v, "sha256": sha, "admission_id": "adm_1"} for n, v, sha in wheels]})


def _verify(zone, verified, tmp_path, calc, deps, handed):  # noqa: F811
    def port(admission_id, target, *, subject, purpose, declared, wheels):
        assert wheels is True and declared and all(isinstance(e, tuple) for e in declared)
        Path(target).mkdir(parents=True)
        for name, data in handed.items():
            (Path(target) / name).write_bytes(data)
    pinned = environment_identity(zone.service.executor, DEFAULT_LOCKFILE, lambda: {**verification_config("0.1.0"), **C2.recorders(2)})
    v = RemoteVerifier(zone.service, verified.store, lambda: pinned, deployed=Deployed(2, install=port), tasks_of=lambda _project: TASKS)
    (tmp_path / "h").mkdir()
    repo, sha = TVS.make_repo(tmp_path / "h", calc, {PD.DEPS_FILE: deps})
    return v.verify(repo=repo, commit=sha, plan=TVS.plan(project_id=PRJ), builder=TVS.BUILDER, candidate_run=RUN, verifying_run="run_v")


@needs_grader
def test_the_listed_package_is_used_and_no_other_file_reaches_the_candidate(zone, verified, tmp_path):  # noqa: F811
    good, sha = wheel(tmp_path / "wh", "helper", "1.0.0", MUL)
    run = _verify(zone, verified, tmp_path, USES, _listed(("helper", "1.0.0", sha)), {good.name: good.read_bytes()})
    assert run.outcome == "PASS" and {"TO-MUL"} <= set(_publish(verified, run)), run.results


@needs_grader
@pytest.mark.parametrize("case", ["another package under the name", "one more file", "an installed tree", "nothing"])
def test_other_files_than_the_commit_lists_give_no_verdict(zone, verified, tmp_path, case):  # noqa: F811
    """Before: PASS, signed. It is no FAIL either: the control plane is at fault, not the candidate."""
    good, sha = wheel(tmp_path / "wh", "helper", "1.0.0", "def mul(a, b):\n    return a + b\n")
    other = wheel(tmp_path / "other", "helper", "1.0.0", MUL)[0].read_bytes()
    handed = {"another package under the name": {good.name: other}, "one more file": {good.name: good.read_bytes(), "calc.py": MUL.encode()},
              "an installed tree": {"helper.py": MUL.encode()}, "nothing": {}}[case]
    with pytest.raises(ExecutorUnavailable, match="other files than the candidate lists for adm_1"):
        _verify(zone, verified, tmp_path, USES, _listed(("helper", "1.0.0", sha)), handed)


def test_the_dependency_controller_hands_over_the_wheels_of_its_admission(env, tmp_path):  # noqa: F811
    ctl, reg, _w, _ = env
    publish(reg)
    aid = ctl.request(LOCK, root="asmhdemo", subject=AGENT).admission_id
    listed = tuple((a.name, a.version, a.sha256) for a in ctl.admissions.load(aid).artifacts)
    d = Deployed(2, install=ctl.install)
    job = SimpleNamespace(took=[], ask=lambda kind, **about: d.answer(json.loads(json.dumps({"kind": kind, "state": "ASKS", "number": 1, **about}))))
    C2.handed(job, "install")(aid, tmp_path / "t", subject=dict(AGENT), purpose="product", declared=listed)
    assert run_import(tmp_path / "t", "asmhdemo") == "demo" and run_import(tmp_path / "t", "asmhdep") == "dep"
    ctl.install(aid, tmp_path / "uv", subject=AGENT, declared=listed)

    def code(root):
        return {str(p.relative_to(root)): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file() and p.suffix != ".pyc" and p.name not in (
            "INSTALLER", "REQUESTED", "RECORD", ".lock", "uv_cache.json", "direct_url.json")}
    assert code(tmp_path / "t") == code(tmp_path / "uv")                                   # as the installer lays it out
    for wrong in (listed[:1], listed + (("more", "1", "sha256:0"),), ((listed[0][0], "9.9", listed[0][2]), listed[1])):
        for wheels in (False, True):
            with pytest.raises(InstallRefused, match="lists other packages than its admission"):
                ctl.install(aid, tmp_path / "no", subject=AGENT, declared=wrong, wheels=wheels)
    assert not (tmp_path / "no").exists()


def _zip(path: Path, members, name="helper", version="1.0.0") -> tuple:
    path.parent.mkdir(exist_ok=True)
    with zipfile.ZipFile(path, "w") as z:
        z.writestr(f"{name}-{version}.dist-info/METADATA", f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n")
        for m, data, mode in members:
            i = zipfile.ZipInfo(m)
            i.external_attr = mode << 16
            z.writestr(i, data)
    import hashlib
    return name, version, "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def test_a_wheel_is_laid_out_as_an_installer_does(tmp_path):
    e = _zip(tmp_path / "w/a.whl", [("helper/__init__.py", "", 0o100644), ("helper/tool", "x", 0o100755), ("helper-1.0.0.data/purelib/pure.py", "p", 0o100644),
                                     ("helper-1.0.0.data/scripts/run", "#!python\n", 0o100644), ("helper-1.0.0.data/headers/h.h", "h", 0o100644),
                                     ("helper-1.0.0.data/data/share/d.txt", "d", 0o100644)])
    place_wheels(tmp_path / "w", [e], tmp_path / "t")
    got = {str(p.relative_to(tmp_path / "t")): stat.S_IMODE(p.stat().st_mode) for p in (tmp_path / "t").rglob("*") if p.is_file()}
    assert got == {"helper/__init__.py": 0o644, "helper/tool": 0o755, "pure.py": 0o644, "bin/run": 0o755, "share/d.txt": 0o644,
                   "helper-1.0.0.dist-info/METADATA": 0o644}


@pytest.mark.parametrize("members,why", [
    ([("../out.py", "x", 0o100644)], "leaves its folder"), ([("/abs.py", "x", 0o100644)], "leaves its folder"),
    ([("helper-1.0.0.data/scripts/../../../x", "x", 0o100644)], "leaves its folder"), ([("a\\b", "x", 0o100644)], "leaves its folder"),
    ([("helper/l", "/etc/passwd", stat.S_IFLNK | 0o777)], "is a link"),
    ([("a", "x", 0o100644), ("a/b", "x", 0o100644)], "a file in one package and a folder")])
def test_a_wheel_that_cannot_be_laid_out_is_refused(tmp_path, members, why):
    e = _zip(tmp_path / "w/a.whl", members)
    with pytest.raises(InstallRefused, match=why):
        place_wheels(tmp_path / "w", [e], tmp_path / "in" / "t")
    assert not [p for p in tmp_path.rglob("*") if p.name in ("out.py", "x", "l")]


def test_a_wheel_that_unpacks_to_too_much_is_refused(tmp_path, monkeypatch):
    from asmh.security import wheel_files as W
    e = _zip(tmp_path / "w/a.whl", [("a", "x" * 5000, 0o100644), ("b", "x" * 5000, 0o100644)])
    for name, limit in (("MAX_UNPACKED", 6000), ("MAX_MEMBERS", 2)):
        with monkeypatch.context() as m, pytest.raises(InstallRefused, match="unpack to more"):
            m.setattr(W, name, limit)
            place_wheels(tmp_path / "w", [e], tmp_path / "t")


@pytest.mark.parametrize("change,why", [(("helper", "1.0.1"), "not the admitted helper 1.0.1"), (("other", "1.0.0"), "not the admitted other"),
                                        (None, "no artifact with the admitted hash")])
def test_a_wheel_is_the_package_its_hash_is_listed_for(tmp_path, change, why):
    name, version, sha = _zip(tmp_path / "w/a.whl", [])
    with pytest.raises(ValidationError, match=why):
        place_wheels(tmp_path / "w", [(*change, sha) if change else (name, version, "sha256:" + "0" * 64)], tmp_path / "t")
    assert not (tmp_path / "t").exists()


def test_a_broken_archive_is_a_refusal(tmp_path):
    import hashlib
    (tmp_path / "w").mkdir()
    (tmp_path / "w/a.whl").write_bytes(b"no zip")
    with pytest.raises(ValidationError, match="not one METADATA"):
        place_wheels(tmp_path / "w", [("helper", "1", "sha256:" + hashlib.sha256(b"no zip").hexdigest())], tmp_path / "t")


@pytest.mark.parametrize("command", [["app/server.py"], ["-m", "server"]])
def test_a_package_never_takes_the_place_of_a_module_of_the_product(tmp_path, command):
    """Before, the packages came first for a script or module of the product; the interpreter puts PYTHONPATH behind the script's folder."""
    for where, text in (("ws/app", "own"), ("deps", "package")):
        (tmp_path / where).mkdir(parents=True)
        (tmp_path / where / "calc.py").write_text(f"X = {text!r}\n")
    (tmp_path / "deps/extra.py").write_text("Y = 'extra'\n")
    (tmp_path / "ws/app/server.py").write_text("import calc, extra\nprint(calc.X, extra.Y)\n")
    cwd = tmp_path / ("ws" if command[0] != "-m" else "ws/app")
    deps = PD.InstalledDependencies(tmp_path, ("adm_1",), ())
    argv = PD.with_dependencies(["python3", *command], deps, root=str(tmp_path))
    (tmp_path / PD.DEPS_DIR).mkdir()
    os.symlink(tmp_path / "deps", tmp_path / PD.DEPS_DIR / "0")
    plain = subprocess.run([sys.executable, *command], cwd=cwd, capture_output=True, text=True, env={"PYTHONPATH": str(tmp_path / "deps")})
    ours = subprocess.run([sys.executable, *argv[1:]], cwd=cwd, capture_output=True, text=True)
    assert ours.stdout == plain.stdout == "own extra\n", ours.stderr


def test_a_folder_is_named_as_git_names_its_tree(tmp_path):
    d = tmp_path / "data"
    (d / "a.b/c").mkdir(parents=True)
    (d / "a.b/c/x.json").write_bytes(b"\0\xff")
    (d / "a").mkdir()
    (d / "a/run").write_text("#!/bin/sh\n")
    (d / "a/run").chmod(0o755)
    (d / "a-1").write_text("")
    git = ["git", "-C", str(d), "-c", "core.autocrlf=false"]
    subprocess.run([*git, "init", "-q"], check=True)
    subprocess.run([*git, "add", "-A"], check=True)
    want = subprocess.run([*git, "write-tree"], check=True, capture_output=True, text=True).stdout.strip()
    import shutil
    shutil.rmtree(d / ".git")
    assert folder_tree(d) == want
    (d / "a/run").chmod(0o644)
    assert folder_tree(d) != want
    (d / "l").symlink_to("a-1")
    with pytest.raises(InstallRefused, match="no plain file"):
        folder_tree(d)


def test_an_install_without_the_candidates_list_is_no_install(tmp_path):
    buf = io.BytesIO()
    tarfile.open(fileobj=buf, mode="w").close()
    job = SimpleNamespace(took=[], ask=lambda kind, **about: {"files": buf.getvalue()})
    with pytest.raises(ValidationError, match="names what the candidate's commit lists"):
        C2.handed(job, "install")("adm_1", tmp_path / "t", subject={}, purpose="product")
