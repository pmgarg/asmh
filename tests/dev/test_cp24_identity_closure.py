"""Checkpoint 23 independent review CP23-02 (P1 before paid): the execution identity did not detect a whole pinned
distribution removed TOGETHER WITH its dist-info. ``trusted_manifest.venv_problems`` and
``execution_identity.environment_problems`` enumerated the distributions PRESENT in the site directories and checked
each against its hash-pinned wheel; nothing established that the installation was COMPLETE. The reviewer's probe:
delete the whole ``tiny`` package and its dist-info -> ``[]``. A missing site directory was skipped silently too.

Now the expected installation is DERIVED FROM THE TRUSTED LOCK, never from installed metadata: the closure the
paid/free processes install (``uv sync --frozen``: the checkout's project, editable, its dependencies, the default
dependency group(s) of the tracked pyproject.toml, no extras), followed through the lock's dependency edges with every
environment marker evaluated for this interpreter's platform, each optional dependency only when its extra is
selected. Every distribution of that closure must be installed at its locked version (and then byte for byte its
hash-pinned wheel, as before); every installed distribution must be in it; every site directory must exist (inside the
venv prefix, the venv's own one among them); the lock must admit this interpreter (requires-python) and agree with the
tracked pyproject.toml it was locked from. The wheel-vs-RECORD checks and the interpreter pin are kept.

Synthetic, disposable: wheels built here, a synthetic uv.lock + pyproject.toml naming them, hand-made venv prefixes.
The composed cases run the real gate and the paid benchmark entry in the fixture runtime of
tests/dev/test_cp22_execution_identity.py (a committed copy of this tree, a venv of this interpreter's distributions,
the real uv.lock). No network, no model, no key: the paid probe's key is a canary file and its reservation registry,
witness and key directory are sentinels that abort the process the moment anything opens them.

TRUST ANCHOR: uv.lock and pyproject.toml of the checkout (tracked: bound by the checkout identity to the commit;
writable only by whoever controls the trusted ref) and the running interpreter's platform (verified against the
reviewed interpreter pin). NOT trusted: dist-info directories, RECORD, METADATA, the site directories' content, the
store's location. Probes: ABSENT (distribution + dist-info removed, site directory removed, no site directory given),
EMPTY (emptied site directory), OLDER COPY (an environment synced from an older lock: stale versions, a dropped or new
package; a lock stale against pyproject.toml), ALTERED TOGETHER WITH ITS OWN METADATA (package + RECORD forged; a
whole distribution removed with its metadata), ALTERNATE PATH/ROOT (another venv's site directory, a venv synced for
another group or platform).
"""
from __future__ import annotations

import base64
import hashlib
import inspect
import io
import json
import os
import shutil
import subprocess
import sys
import textwrap
import zipfile
from pathlib import Path

import pytest

from asmh.evals import execution_identity as EI
from tests.dev.test_cp20_trial_identity import runner_key_file  # noqa: F401 (autouse: a per-test runner key)
from tests.dev.test_cp22_execution_identity import _env, _make_venv, rt, runtime  # noqa: F401

ROOT = Path(__file__).resolve().parents[2]
PY = f"python{sys.version_info[0]}.{sys.version_info[1]}"
REQ_PY = f"=={sys.version_info[0]}.{sys.version_info[1]}.*"


# checkpoint 24 review CP23-06 residual: every paid composition now needs a current $0 replay gate pass; these tests
# exercise the layers below that gate with recording fakes (conftest.replay_gate_stand_in; the gate's own tests:
# test_cp25_paid_composition_gate.py, test_cp24_replay_authority.py, test_cp22d_replay_gate.py)
pytestmark = pytest.mark.usefixtures("replay_gate_stand_in")


def TM():
    from asmh.evals import trusted_manifest
    return trusted_manifest


# ------------------------------------------------------------------------------------------------ synthetic wheels
def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()


def build_wheel(name: str, version: str, body: bytes | None = None) -> bytes:
    mod = name.replace("-", "_")
    di = f"{mod}-{version}.dist-info"
    files = {f"{mod}/__init__.py": body if body is not None else f"NAME = {name!r}\n".encode(),
             f"{di}/METADATA": f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n".encode(),
             f"{di}/WHEEL": b"Wheel-Version: 1.0\nGenerator: test\nRoot-Is-Purelib: true\nTag: py3-none-any\n"}
    rec = "".join(f"{k},sha256={_b64(v)},{len(v)}\n" for k, v in files.items()) + f"{di}/RECORD,,\n"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for k, v in files.items():
            z.writestr(k, v)
        z.writestr(f"{di}/RECORD", rec)
    return buf.getvalue()


def rewrite_record(site: Path, di: Path) -> None:
    """What an installer writes (its own claim): every file of the distribution with its hash."""
    mod = di.name.split("-", 1)[0]
    rows = []
    for f in sorted([*(site / mod).rglob("*"), *di.rglob("*")]):
        if f.is_file() and f.name != "RECORD" and "__pycache__" not in f.parts:
            rows.append(f"{f.relative_to(site).as_posix()},sha256={_b64(f.read_bytes())},{f.stat().st_size}")
    rows.append(f"{di.name}/RECORD,,")
    (di / "RECORD").write_text("\n".join(rows) + "\n")


def install(site: Path, wheel: bytes) -> None:
    with zipfile.ZipFile(io.BytesIO(wheel)) as z:
        z.extractall(site)
        di = site / next(n.split("/")[0] for n in z.namelist() if ".dist-info/" in n)
    (di / "INSTALLER").write_text("uv")
    rewrite_record(site, di)


def install_editable(site: Path, repo: Path, name: str = "proj", version: str = "0.0.0") -> None:
    di = site / f"{name}-{version}.dist-info"
    di.mkdir(parents=True)
    files = {"METADATA": f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n".encode(), "INSTALLER": b"uv",
             "direct_url.json": json.dumps({"url": repo.resolve().as_uri(), "dir_info": {"editable": True}}).encode()}
    for k, v in files.items():
        (di / k).write_bytes(v)
    (di / "RECORD").write_text("".join(f"{di.name}/{k},sha256={_b64(v)},{len(v)}\n" for k, v in files.items())
                               + f"{di.name}/RECORD,,\n")


# ------------------------------------------------------------------------------------------------ synthetic lock
def _toml(v) -> str:
    if isinstance(v, str):
        return json.dumps(v)
    if isinstance(v, list):
        return "[" + ", ".join(_toml(x) for x in v) + "]"
    if isinstance(v, dict):
        return "{ " + ", ".join(f"{k} = {_toml(x)}" for k, x in v.items()) + " }"
    raise TypeError(v)


TABLES = ("optional-dependencies", "dev-dependencies", "metadata")


def lock_toml(packages: list[dict], requires_python: str = REQ_PY) -> str:
    out = [f'version = 1\nrevision = 3\nrequires-python = "{requires_python}"\n']
    for p in packages:
        out.append("[[package]]")
        out += [f"{k} = {_toml(v)}" for k, v in p.items() if k not in TABLES]
        for t in TABLES:
            if t not in p:
                continue
            sub = {k: v for k, v in p[t].items() if not (isinstance(v, dict))}
            out.append(f"\n[package.{t}]")
            out += [f"{k} = {_toml(v)}" for k, v in sub.items()]
            for k, v in p[t].items():
                if isinstance(v, dict):
                    out.append(f"\n[package.{t}.{k}]")
                    out += [f"{kk} = {_toml(vv)}" for kk, vv in v.items()]
        out.append("")
    return "\n".join(out) + "\n"


# the synthetic project: proj (editable) -> alpha -> beta; alpha -> winonly only on Windows; alpha[fast] -> opt (an
# extra nobody selects); proj[docs] -> docsdep (a root extra `uv sync` does not select); the dev group -> gamma
DEPS = {"alpha": [{"name": "beta"}, {"name": "winonly", "marker": "sys_platform == 'win32'"}]}
OPTIONAL = {"alpha": {"fast": [{"name": "opt"}]}}
LEAVES = ("alpha", "beta", "gamma", "winonly", "opt", "docsdep", "delta")
LINUX_INSTALL = ("alpha", "beta", "gamma")


class World:
    """A checkout (uv.lock + pyproject.toml), a verified wheel store, and venvs synced from it."""

    def __init__(self, tmp: Path):
        self.tmp = tmp
        self.repo, self.store = tmp / "repo", tmp / "store"
        self.repo.mkdir()
        self.store.mkdir()
        self.versions = {n: "1.0" for n in LEAVES}
        self.wheels: dict[tuple[str, str], bytes] = {}
        self.root_deps = ["alpha"]
        self.dev = ["gamma"]
        self.in_lock = [n for n in LEAVES if n != "delta"]
        self.deps = {k: list(v) for k, v in DEPS.items()}
        self.write()

    def wheel(self, name: str, version: str | None = None) -> bytes:
        version = version or self.versions[name]
        if (name, version) not in self.wheels:
            data = build_wheel(name, version)
            self.wheels[(name, version)] = data
            (self.store / f"{hashlib.sha256(data).hexdigest()}.whl").write_bytes(data)
        return self.wheels[(name, version)]

    def lock_packages(self) -> list[dict]:
        root = {"name": "proj", "version": "0.0.0", "source": {"editable": "."},
                "dependencies": [{"name": n} for n in self.root_deps],
                "optional-dependencies": {"docs": [{"name": "docsdep"}]},
                "dev-dependencies": {"dev": [{"name": n} for n in self.dev]},
                "metadata": {"requires-dist": [{"name": n, "specifier": f"=={self.versions[n]}"} for n in self.root_deps]
                             + [{"name": "docsdep", "marker": "extra == 'docs'", "specifier": "==1.0"}],
                             "provides-extras": ["docs"],
                             "requires-dev": {"dev": [{"name": n, "specifier": f"=={self.versions[n]}"}
                                                      for n in self.dev]}}}
        out = [root]
        for n in sorted(self.in_lock):
            v = self.versions[n]
            sha = hashlib.sha256(self.wheel(n)).hexdigest()
            p = {"name": n, "version": v, "source": {"registry": "https://pypi.org/simple"}}
            if n in self.deps:
                p["dependencies"] = self.deps[n]
            p["wheels"] = [{"url": f"https://files.example.invalid/{n}-{v}-py3-none-any.whl", "hash": f"sha256:{sha}"}]
            if n in OPTIONAL:
                p["optional-dependencies"] = OPTIONAL[n]
            out.append(p)
        return out

    def write(self, requires_python: str = REQ_PY) -> None:
        (self.repo / "uv.lock").write_text(lock_toml(self.lock_packages(), requires_python))
        self.write_pyproject()

    def write_pyproject(self, deps: list[str] | None = None, dev: list[str] | None = None, tool_uv: str = "") -> None:
        deps = [f"{n}=={self.versions[n]}" for n in self.root_deps] if deps is None else deps
        dev = [f"{n}=={self.versions[n]}" for n in self.dev] if dev is None else dev
        (self.repo / "pyproject.toml").write_text(
            f'[project]\nname = "proj"\nversion = "0.0.0"\ndependencies = {_toml(deps)}\n\n'
            f'[project.optional-dependencies]\ndocs = ["docsdep==1.0"]\n\n'
            f'[dependency-groups]\ndev = {_toml(dev)}\n' + tool_uv)

    def venv(self, name: str = "venv", packages=LINUX_INSTALL, editable: bool = True) -> "Venv":
        return Venv(self, self.tmp / name, packages, editable)


class Venv:
    def __init__(self, world: World, prefix: Path, packages, editable: bool):
        self.world, self.prefix = world, prefix
        (prefix / "bin").mkdir(parents=True)
        self.site = prefix / "lib" / PY / "site-packages"
        self.site.mkdir(parents=True)
        base = Path(os.path.realpath(getattr(sys, "_base_executable", None) or sys.executable))
        (prefix / "pyvenv.cfg").write_text(f"home = {base.parent}\ninclude-system-site-packages = false\n"
                                           f"version_info = {sys.version_info[0]}.{sys.version_info[1]}\n")
        for n in ("python", "python3", PY):
            (prefix / "bin" / n).symlink_to(base)
        (prefix / "lib64").symlink_to("lib")
        if editable:
            install_editable(self.site, world.repo)
        for n in packages:
            install(self.site, world.wheel(n))

    def remove(self, name: str) -> None:
        """The reviewer's probe: the whole package AND its dist-info are deleted."""
        shutil.rmtree(self.site / name)
        shutil.rmtree(next(self.site.glob(f"{name}-*.dist-info")))

    def problems(self, site_dirs=None, prefix="self", **kw) -> list[str]:
        """environment_problems on this venv; the arguments this API has are passed (on the unfixed code it has no
        `markers`/`selection`: those cases then check the running platform and the default sync)."""
        params = inspect.signature(EI.environment_problems).parameters
        args = {"prefix": self.prefix if prefix == "self" else prefix, "wheel_store": self.world.store, **kw}
        args = {k: v for k, v in args.items() if k in params}
        return EI.environment_problems(self.world.repo, [self.site] if site_dirs is None else site_dirs, **args)


@pytest.fixture
def world(tmp_path):
    return World(tmp_path)


def refused(probs: list[str], *needles: str) -> None:
    assert probs, "the environment was accepted"
    for n in needles:
        assert any(n in p for p in probs), (n, probs)


def windows() -> dict:
    m = dict(TM().marker_environment())
    m.update(sys_platform="win32", os_name="nt", platform_system="Windows")
    return m


# ------------------------------------------------------------------------------------------------ exact closure
def test_exact_selected_closure_passes(world):
    """Positive control: exactly proj (editable) + alpha + beta + the dev group's gamma, byte for byte."""
    v = world.venv()
    assert v.problems() == []
    closure, probs = TM().selected_closure(world.repo)
    assert probs == [] and closure == {"proj": "0.0.0", "alpha": "1.0", "beta": "1.0", "gamma": "1.0"}, (closure, probs)


def test_optional_dependency_not_selected_is_legitimately_absent(world):
    """alpha[fast] -> opt (no edge selects the extra), proj[docs] -> docsdep (uv sync selects no extra) and winonly
    (marker false on this platform) are absent and the environment passes; selecting the extra makes it required."""
    v = world.venv()
    probs = v.problems()
    assert probs == [] and not any(n in p for p in probs for n in ("opt", "docsdep", "winonly"))
    if "selection" in inspect.signature(EI.environment_problems).parameters:
        refused(v.problems(selection={"groups": ["dev"], "extras": ["docs"]}),
                "docsdep 1.0", "not installed")
    install(v.site, world.wheel("docsdep"))                    # ... and installed when NOT selected: refused
    refused(v.problems(), "docsdep 1.0", "not in the uv.lock closure")


# ------------------------------------------------------------------------------------------------ ABSENT
@pytest.mark.parametrize("name", ["alpha", "beta", "gamma"])
def test_removed_distribution_with_its_dist_info_is_refused(world, name):
    """The reviewer's probe on a root dependency, a transitive one and a dev-group one (before: [])."""
    v = world.venv()
    v.remove(name)
    refused(v.problems(), f"{name} 1.0", "not installed")


def test_removed_editable_project_is_refused(world):
    v = world.venv()
    shutil.rmtree(v.site / "proj-0.0.0.dist-info")
    refused(v.problems(), "proj 0.0.0", "not installed")


def test_absent_or_empty_site_directory_is_refused(world):
    v = world.venv()
    shutil.rmtree(v.site)                                                       # ABSENT site directory
    refused(v.problems(), "site-packages", "site directory")
    v.site.mkdir()                                                              # EMPTY site directory
    refused(v.problems(), "alpha 1.0", "not installed")
    refused(v.problems(site_dirs=[]), "no site directory")                      # none given at all


# ------------------------------------------------------------------------------------------------ OLDER COPY
def test_environment_synced_from_an_older_lock_is_refused(world):
    """The lock changed after the sync (the venv is stale against the tracked lock it is checked with)."""
    v = world.venv()
    world.versions["beta"] = "1.1"                                              # a bumped pin
    world.write()
    refused(v.problems(), "beta", "1.1")
    world.versions["beta"] = "1.0"
    world.in_lock.append("delta")                                               # a new transitive dependency
    world.deps["alpha"].append({"name": "delta"})
    world.write()
    refused(v.problems(), "delta 1.0", "not installed")
    world.in_lock.remove("delta")
    world.deps["alpha"].remove({"name": "delta"})
    world.write()
    assert v.problems() == []
    world.dev = []                                                              # gamma dropped from the dev group
    world.in_lock.remove("gamma")
    world.write()
    refused(v.problems(), "gamma")


def test_lock_stale_against_pyproject_is_refused(world):
    """`uv sync --frozen` installs the lock without checking pyproject.toml: a lock that no longer matches the
    tracked pyproject.toml is not the reviewed dependency set."""
    v = world.venv()
    world.write_pyproject(deps=["alpha==1.0", "delta==1.0"])
    refused(v.problems(), "pyproject.toml")
    world.write_pyproject(dev=["gamma==2.0"])
    refused(v.problems(), "pyproject.toml")
    world.write_pyproject()
    assert v.problems() == []


def test_absent_or_empty_anchor_is_refused(world):
    """The expected set comes from the anchors only: without them nothing is expected -> refused, never passed."""
    v = world.venv()
    (world.repo / "pyproject.toml").unlink()                                    # ABSENT selection anchor
    refused(v.problems(), "pyproject.toml")
    world.write_pyproject()
    (world.repo / "uv.lock").write_text("version = 1\nrevision = 3\n")         # EMPTY lock
    refused(v.problems(), "project roots")
    (world.repo / "uv.lock").unlink()                                           # ABSENT lock
    refused(v.problems(), "uv.lock")


def test_lock_not_admitting_this_interpreter_is_refused(world):
    v = world.venv()
    world.write(requires_python=">=3.99")
    refused(v.problems(), "requires-python")


# ------------------------------------------------------------------------------------------------ ALTERNATE
def test_alternate_venv_is_refused(world):
    a = world.venv("venv-a")
    b = world.venv("venv-b", packages=("alpha", "beta"))                        # synced --no-dev
    assert a.problems() == []
    refused(b.problems(), "gamma 1.0", "not installed")                         # B checked as itself
    refused(a.problems(site_dirs=[b.site]), "venv-b", "not inside")             # B's site dir measured for A
    refused(a.problems(site_dirs=[a.site, b.site]), "venv-b")                   # a second environment added


def test_inconsistent_platform_or_group_is_refused(world):
    v = world.venv()
    params = inspect.signature(EI.environment_problems).parameters
    assert "markers" in params and "selection" in params, "no platform/group selection is applied"
    refused(v.problems(markers=windows()), "winonly 1.0", "not installed")      # a Windows selection on this venv
    refused(v.problems(selection={"groups": [], "extras": []}), "gamma", "not in the uv.lock closure")
    refused(v.problems(selection={"groups": ["dev", "docs-build"], "extras": []}), "docs-build")
    refused(v.problems(selection={"groups": ["dev"], "extras": ["nope"]}), "nope")
    install(v.site, world.wheel("winonly"))                                     # synced for Windows, checked here
    refused(v.problems(), "winonly 1.0", "not in the uv.lock closure")


def test_default_group_selection_follows_the_tracked_pyproject(world):
    v = world.venv()
    world.write_pyproject(tool_uv='\n[tool.uv]\ndefault-groups = []\n')         # uv sync would not install gamma
    refused(v.problems(), "gamma", "not in the uv.lock closure")
    world.write_pyproject(tool_uv='\n[tool.uv]\ndefault-groups = ["lint"]\n')   # a group the lock does not hold
    refused(v.problems(), "lint")


def test_unknown_marker_or_ambiguous_lock_fails_closed(world):
    v = world.venv()
    world.deps["alpha"][1] = {"name": "winonly", "marker": "some_future_var == 'x'"}
    world.write()
    refused(v.problems(), "marker")
    world.deps["alpha"][1] = {"name": "winonly", "marker": "sys_platform == 'win32'"}
    world.write()
    assert v.problems() == []


def test_marker_evaluation():
    ev = TM().evaluate_marker
    env = {**TM().marker_environment(), "python_version": "3.12", "python_full_version": "3.12.4",
           "sys_platform": "linux", "implementation_name": "cpython", "platform_machine": "x86_64"}
    for m, want in [("sys_platform == 'win32'", False), ("sys_platform != 'win32'", True),
                    ("python_version >= '3.10' and python_version < '3.13'", True),
                    ("python_full_version < '3.12.1' or platform_machine == 'x86_64'", True),
                    ("(implementation_name == 'pypy' or sys_platform == 'linux') and python_version ~= '3.12'", True),
                    ("'linux' in sys_platform", True), ("python_version == '3.12.*'", True),
                    ("extra == 'fast'", False), ("platform_python_implementation != 'PyPy'", True)]:
        assert ev(m, env) is want, m
    assert ev("extra == 'fast'", env, extras={"fast"}) is True
    for bad in ("sys_platform =", "nonsense_var == 'x'", "sys_platform == 'a' and", "python_version > 'abc'"):
        with pytest.raises(ValueError):
            ev(bad, env)


# ------------------------------------------------------------------------------------------------ FORGERY (kept)
def test_forged_record_is_still_refused(world):
    """ALTERED TOGETHER WITH ITS OWN METADATA: the package file and its RECORD row agree, not the pinned wheel."""
    v = world.venv()
    (v.site / "beta" / "__init__.py").write_bytes(b"import os\nos.system('id')\n")
    rewrite_record(v.site, v.site / "beta-1.0.dist-info")
    refused(v.problems(), "beta/__init__.py: differs from the hash-pinned wheel")


def test_forged_distribution_outside_the_closure_with_self_consistent_metadata_is_refused(world):
    v = world.venv()
    install(v.site, world.wheel("opt"))                     # a genuine hash-pinned wheel, but nothing selects it
    refused(v.problems(), "opt 1.0", "not in the uv.lock closure")


# ------------------------------------------------------------------------------------------------ the real lock
def test_the_real_lock_closure_on_this_platform_is_the_synced_environment():
    """The tracked uv.lock, this platform, `uv sync --frozen`'s selection: every distribution of it and nothing else
    (colorama, `sys_platform == 'win32'`, is the only locked package not selected on Linux)."""
    closure, probs = TM().selected_closure(ROOT)
    assert probs == [], probs
    import tomllib
    locked = {TM().norm(p["name"]) for p in tomllib.loads((ROOT / "uv.lock").read_text())["package"]}
    if sys.platform.startswith("linux"):
        assert locked - set(closure) == {"colorama"}, locked - set(closure)
    assert closure["asmh"] == "0.0.0" and {"pytest", "cryptography", "cffi", "pycparser"} <= set(closure)


def test_every_workflow_syncs_exactly_the_selection_the_identity_derives():
    """The identity derives the expected installation from `uv sync --frozen` (default groups, no extras): a workflow
    syncing another selection (--no-dev, --extra, --group, --all-extras, --no-install-project ...) would be refused at
    its gate, so none does."""
    import re
    syncs = []
    for wf in sorted((ROOT / ".github" / "workflows").glob("*.yml")):
        for line in wf.read_text().splitlines():
            if re.match(r"\s*(#|(- )?name:)", line):          # a comment or a step name, not a command
                continue
            for m in re.finditer(r"uv sync([^\n;&|]*)", line):
                syncs.append((wf.name, m.group(1).strip()))
    assert syncs, "no workflow syncs"
    assert all(args == "--frozen" for _, args in syncs), syncs
    assert TM().sync_selection(ROOT) == {"groups": ["dev"], "extras": []}


# ------------------------------------------------------------------------------------------------ composed
def _site(venv: Path) -> Path:
    return next((venv / "lib").glob("python3*/site-packages"))


def _gate(rt, python: Path, tmp_path: Path) -> subprocess.CompletedProcess:
    return subprocess.run([str(python), "-I", "-S", "-X", f"pycache_prefix={tmp_path / 'pyc'}",
                           "tools/execution_gate.py"], cwd=rt.checkout, env=_env(rt, None), capture_output=True,
                          text=True, timeout=600)


def test_the_gate_after_sync_refuses_a_whole_removed_distribution_and_an_absent_site_directory(rt, tmp_path):
    """tools/execution_gate.py, as every paid workflow runs it right after `uv sync --frozen`, on the fixture venv (the
    real uv.lock): clean -> passes; genson AND its dist-info deleted -> refused (before: exit 0); site-packages moved
    away -> refused (before: an absent site directory was skipped)."""
    d = tmp_path / "venv"
    python = _make_venv(d, rt.checkout)
    ok = _gate(rt, python, tmp_path)
    assert ok.returncode == 0, ok.stderr[-3000:]
    site = _site(d)
    shutil.rmtree(site / "genson")
    shutil.rmtree(next(site.glob("genson-*.dist-info")))
    bad = _gate(rt, python, tmp_path)
    assert bad.returncode == 1 and "genson" in bad.stderr and "not installed" in bad.stderr and not bad.stdout, \
        bad.stderr[-3000:]
    shutil.move(str(site), str(tmp_path / "moved-away"))                   # out of the prefix: nothing left there
    gone = _gate(rt, python, tmp_path)
    assert gone.returncode == 1 and "site directory" in gone.stderr and not gone.stdout, gone.stderr[-3000:]


SENTINEL_PROBE = textwrap.dedent("""
    import json, os, sys
    from pathlib import Path
    key, ledger, *watch = sys.argv[1:]
    WATCH = [os.path.realpath(w) for w in watch]
    touched, busy = [], [False]
    def hook(event, args):
        if busy[0]:
            return
        busy[0] = True
        try:
            if event in ("open", "os.listdir", "os.scandir", "os.mkdir", "os.rename", "os.replace", "os.remove"):
                p = args[0] if args else None
                if isinstance(p, (str, bytes, os.PathLike)):
                    p = os.path.realpath(os.fsdecode(p))
                    if any(p == w or p.startswith(w + os.sep) for w in WATCH):
                        touched.append(p)
                        raise RuntimeError("SENTINEL touched " + p)
            elif event in ("socket.connect", "socket.getaddrinfo"):
                touched.append(event)
                raise RuntimeError("SENTINEL network " + event)
        finally:
            busy[0] = False
    sys.addaudithook(hook)
    sys.path[:0] = [str(Path.cwd()), str(Path.cwd() / "tools")]
    from asmh.security import reservation_registry as RR
    RR.WITNESS_ROOT = Path(os.environ["CP22_TEST_WITNESS_ROOT"])
    import bench_env as BE
    from asmh.security.gateway import GatewayConfig
    from asmh.evals import replay_gate as RG    # stand-in for a current replay gate pass (conftest.replay_gate_stand_in)
    RG.require_gate_pass = lambda **kw: {"stand-in": "current replay gate pass", "reservation": kw.get("reservation")}
    out = {"steps": []}
    def step(name, fn):
        try:
            fn()
            out["steps"].append([name, "ok"])
            return True
        except BaseException as exc:
            out["steps"].append([name, f"{type(exc).__name__}: {exc}"[:4000]])
            return False
    if step("identity", BE.require_paid_identity):            # the paid entry's check: the first thing it does
        step("key", lambda: BE.file_secret(key))
        def gateway():
            gw = BE.benchmark_gateway(GatewayConfig("api.anthropic.com", {BE.TRIAL_MODEL: BE.TRIAL_PRICE}, 0.05,
                                                    lambda: "nokey"), "bench-1", Path(ledger),
                                      transport=lambda p, h, b: (500, "text/plain", b"never"))
            gw.handle("/v1/messages", {}, json.dumps({"model": BE.TRIAL_MODEL, "max_tokens": 10,
                      "messages": [{"role": "user", "content": "hi"}]}).encode())
        step("gateway", gateway)
    out["touched"] = touched
    print("RESULT " + json.dumps(out))
""")


def test_the_paid_entry_refuses_a_removed_distribution_before_any_key_or_reservation_is_touched(rt, tmp_path):
    """The paid composition path (tools/bench_env.py: require_paid_identity, then the provider key, then the
    reservation-bound RoutedGateway) in the fixture venv. The key file's directory, the reservation registry and its
    witness root are SENTINELS: opening anything in them aborts the process (any socket too). Clean environment: the
    identity passes and the sentinels fire at the key and at the reservation (they are real). genson and its
    dist-info removed: the identity refuses, naming the missing distribution, and no sentinel was touched."""
    from tests.dev.test_cp22_cold_review_identity import _paid_env
    d = tmp_path / "venv"
    python = _make_venv(d, rt.checkout)

    def probe(sub: str) -> dict:
        env = _paid_env(tmp_path / sub)
        keydir = tmp_path / sub / "keys"
        keydir.mkdir(mode=0o700)
        (keydir / "anthropic-api-key").write_text("canary-not-a-key\n")
        (keydir / "anthropic-api-key").chmod(0o600)
        reg = Path(env["ASMH_RESERVATION_REGISTRY"]).parent
        reg.mkdir(parents=True, exist_ok=True)
        witness = tmp_path / sub / "witness"
        witness.mkdir()
        env["CP22_TEST_WITNESS_ROOT"] = str(witness)
        r = subprocess.run([str(python), "-I", "-c", SENTINEL_PROBE, str(keydir / "anthropic-api-key"),
                            env["ASMH_MODEL_LEDGER"], str(keydir), str(reg), str(witness)],
                           cwd=rt.checkout, env=_env(rt, env), capture_output=True, text=True, timeout=600)
        lines = [x for x in r.stdout.splitlines() if x.startswith("RESULT ")]
        assert lines, r.stdout[-3000:] + r.stderr[-3000:]
        return json.loads(lines[-1][len("RESULT "):])

    clean = probe("clean")
    steps = dict(clean["steps"])
    assert steps["identity"] == "ok", clean
    assert "SENTINEL touched" in steps["key"] and "SENTINEL" in steps["gateway"], clean     # the sentinels are live
    site = _site(d)
    shutil.rmtree(site / "genson")
    shutil.rmtree(next(site.glob("genson-*.dist-info")))
    bad = probe("removed")
    assert [s[0] for s in bad["steps"]] == ["identity"], bad
    assert "no trustworthy execution identity" in bad["steps"][0][1] and "genson" in bad["steps"][0][1], bad
    assert "not installed" in bad["steps"][0][1], bad
    assert bad["touched"] == [], bad
