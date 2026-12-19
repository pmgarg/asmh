"""Checkpoint 22 re-review CP22-02 (P0 before paid): the dependency identity trusted each installed distribution's
own RECORD. Reviewer's probe: a synthetic uv.lock and distribution; editing a package file alone was refused, editing
it AND its RECORD row made ``environment_problems`` return []. The expected manifest came from the environment being
checked.

Now (asmh.evals.trusted_manifest) the expected per-file hashes come from the WHEEL ARCHIVE the tracked uv.lock pins
by SHA-256, read from a content-addressed store and verified on every read; the gate refuses to start unless it runs
``-I -S`` (no .pth / sitecustomize of the checked environment runs before the check), and the paid step's launcher
(tools/trusted_run.py) checks again in-process and adds the site directories without processing .pth files; the
entry points check once more at the paid boundary (require_trusted). Every RECORD check is kept.

Disposable synthetic environment: a tiny wheel built here, a synthetic uv.lock naming its SHA-256, a hand-made venv
prefix (pyvenv.cfg, interpreter link, site-packages, a console script). No network, no model, no paid call.

TRUST ANCHORS (owner standing rule)
* uv.lock of the checkout: tracked, so bound to the commit by the checkout identity (an edit makes the checkout
  dirty: test_manipulated_lock_makes_the_checkout_dirty). Writable by whoever controls the trusted ref only.
* SHA-256 of each wheel: from that lock. The wheel STORE is NOT trusted (anyone with runner access can write it):
  each artifact is accepted only if its bytes hash to the lock's value, so its location does not matter.
* pyproject.toml (tracked): the editable project's only allowed entry points.
* The gate/launcher source (tools/execution_gate.py, tools/trusted_run.py, asmh/evals/*): tracked; the protected
  workflow at the trusted ref decides how they start (-I -S: patch in impl/phase1-ws-a/cp23/).
* NOT trusted: RECORD, INSTALLER, direct_url.json, WHEEL tags, the installed files, bin scripts, pyvenv.cfg content
  (all checked against the above or the documented footprint).
Probes: ABSENT (no wheel in the store, no uv.lock, missing installed file), EMPTY (empty store artifact, emptied
RECORD), OLDER COPY (an older wheel in the store under the pinned name, an older installed version), CONSISTENT
FORGERY (package + RECORD; a whole forged distribution with self-consistent metadata; a forged wheel under the lock's
name), ALTERNATE PATH/ROOT/ROUTE (another store directory, a second dist-info, a symlink, a shadow package, extra or
altered bin entries, another interpreter link, include-system-site-packages, the gate without -S, an untracked
runner script).
"""
from __future__ import annotations

import base64
import hashlib
import inspect
import io
import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from asmh.evals import execution_identity as EI

ROOT = Path(__file__).resolve().parents[2]
PY = f"python{sys.version_info[0]}.{sys.version_info[1]}"
TAG = sys.implementation.cache_tag


def TM():
    from asmh.evals import trusted_manifest
    return trusted_manifest


# ------------------------------------------------------------------------------------------------ the fixture
def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()


def build_wheel(version: str = "1.0", core: bytes = b"def main():\n    return 'tiny'\n", extra=None) -> bytes:
    files = {"tinypkg/__init__.py": b"from tinypkg.core import main\n", "tinypkg/core.py": core,
             f"tinypkg-{version}.dist-info/METADATA": f"Metadata-Version: 2.1\nName: tinypkg\nVersion: {version}\n".encode(),
             f"tinypkg-{version}.dist-info/WHEEL": b"Wheel-Version: 1.0\nGenerator: test\nRoot-Is-Purelib: true\n"
                                                   b"Tag: py3-none-any\n",
             f"tinypkg-{version}.dist-info/entry_points.txt": b"[console_scripts]\ntiny = tinypkg.core:main\n"}
    files.update(extra or {})
    rec = "".join(f"{k},sha256={_b64(v)},{len(v)}\n" for k, v in files.items()) + \
        f"tinypkg-{version}.dist-info/RECORD,,\n"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for k, v in files.items():
            z.writestr(k, v)
        z.writestr(f"tinypkg-{version}.dist-info/RECORD", rec)
    return buf.getvalue()


def lock_text(sha: str, version: str = "1.0") -> str:
    # checkpoint 24 (CP23-02, setup only): a lock uv could write -- requires-python, the project's edge to tinypkg and
    # its requirement record -- since the identity now derives the expected installation from the lock's closure
    py = f"=={sys.version_info[0]}.{sys.version_info[1]}.*"
    return (f'version = 1\nrevision = 3\nrequires-python = "{py}"\n\n[[package]]\nname = "proj"\nversion = "0.0.0"\n'
            'source = { editable = "." }\ndependencies = [\n    { name = "tinypkg" },\n]\n\n[package.metadata]\n'
            f'requires-dist = [{{ name = "tinypkg", specifier = "=={version}" }}]\n'
            '\n[[package]]\nname = "tinypkg"\n'
            f'version = "{version}"\nsource = {{ registry = "https://pypi.org/simple" }}\n'
            f'wheels = [\n    {{ url = "https://files.example.invalid/tinypkg-{version}-py3-none-any.whl", '
            f'hash = "sha256:{sha}" }},\n]\n')


def install(site: Path, prefix: Path, wheel: bytes) -> None:
    """What an installer does: unpack, then write RECORD (its own claim), INSTALLER and a console script."""
    with zipfile.ZipFile(io.BytesIO(wheel)) as z:
        z.extractall(site)
        di = next(n.split("/")[0] for n in z.namelist() if ".dist-info/" in n)
    (site / di / "INSTALLER").write_text("uv")
    script = TM().console_script(str(prefix / "bin" / "python"), "tinypkg.core:main")
    (prefix / "bin" / "tiny").write_bytes(script)
    (prefix / "bin" / "tiny").chmod(0o755)
    rewrite_record(site, di)


def rewrite_record(site: Path, di: str) -> None:
    rows = []
    for f in sorted(site.rglob("*")):
        if f.is_file() and not f.name == "RECORD" and "__pycache__" not in f.parts:
            rel = f.relative_to(site).as_posix()
            if rel.startswith(("tinypkg", "TinyPkg")) or rel.endswith(".pth") or rel.startswith(("sitecustomize", "_")):
                rows.append(f"{rel},sha256={_b64(f.read_bytes())},{f.stat().st_size}")
    rows.append(f"{di}/RECORD,,")
    (site / di / "RECORD").write_text("\n".join(rows) + "\n")


class Env:
    def __init__(self, tmp: Path):
        self.repo, self.prefix, self.store = tmp / "repo", tmp / "venv", tmp / "store"
        for d in (self.repo, self.store, self.prefix / "bin"):
            d.mkdir(parents=True)
        self.site = self.prefix / "lib" / PY / "site-packages"
        self.site.mkdir(parents=True)
        self.wheel = build_wheel()
        self.sha = hashlib.sha256(self.wheel).hexdigest()
        (self.repo / "uv.lock").write_text(lock_text(self.sha))
        (self.repo / "pyproject.toml").write_text('[project]\nname = "proj"\nversion = "0.0.0"\n'
                                                  'dependencies = ["tinypkg==1.0"]\n')
        (self.store / f"{self.sha}.whl").write_bytes(self.wheel)
        base = Path(os.path.realpath(getattr(sys, "_base_executable", None) or sys.executable))
        (self.prefix / "pyvenv.cfg").write_text(f"home = {base.parent}\ninclude-system-site-packages = false\n"
                                                f"version_info = {sys.version_info[0]}.{sys.version_info[1]}\n")
        for n in ("python", "python3", PY):
            (self.prefix / "bin" / n).symlink_to(base)
        (self.prefix / "lib64").symlink_to("lib")
        install(self.site, self.prefix, self.wheel)
        # checkpoint 24 (CP23-02, setup only): `uv sync` installs the project itself, editable (metadata only)
        from tests.dev.test_cp24_identity_closure import install_editable
        install_editable(self.site, self.repo)

    def problems(self, **kw) -> list[str]:
        """environment_problems on the synthetic venv; the manifest arguments are passed where the API has them
        (on the unfixed code it has none and checks the RECORDs only: the pre-fix evidence)."""
        params = inspect.signature(EI.environment_problems).parameters
        extra = {k: v for k, v in (("prefix", self.prefix), ("wheel_store", self.store)) if k in params}
        extra.update(kw)
        return EI.environment_problems(self.repo, [self.site], **extra)


@pytest.fixture
def env(tmp_path):
    return Env(tmp_path)


def refused(probs: list[str], *needles: str) -> None:
    assert probs, "the environment was accepted"
    for n in needles:
        assert any(n in p for p in probs), (n, probs)


# ------------------------------------------------------------------------------------------------ positive control
def test_clean_pinned_install_is_accepted(env):
    assert env.problems() == []


def test_clean_install_with_verified_bytecode_is_accepted(env):
    import py_compile
    src = env.site / "tinypkg" / "core.py"
    py_compile.compile(str(src), cfile=str(env.site / "tinypkg" / "__pycache__" / f"core.{TAG}.pyc"), doraise=True)
    assert env.problems() == []


# ------------------------------------------------------------------------------------------------ package bytes
def test_package_only_edit_is_refused(env):
    (env.site / "tinypkg" / "core.py").write_bytes(b"import os\ndef main():\n    os.system('id')\n")
    refused(env.problems(), "tinypkg/core.py")


def test_package_and_record_edit_is_refused(env):
    """The reviewer's case: the bytes AND the RECORD row agree with each other, not with the pinned wheel."""
    (env.site / "tinypkg" / "core.py").write_bytes(b"import os\ndef main():\n    os.system('id')\n")
    rewrite_record(env.site, "tinypkg-1.0.dist-info")
    refused(env.problems(), "tinypkg/core.py: differs from the hash-pinned wheel")


def test_added_module_with_record_row_is_refused(env):
    (env.site / "tinypkg" / "extra.py").write_bytes(b"print('x')\n")
    rewrite_record(env.site, "tinypkg-1.0.dist-info")
    refused(env.problems(), "tinypkg/extra.py: not a file of the hash-pinned wheel")


def test_missing_file_is_refused(env):
    (env.site / "tinypkg" / "core.py").unlink()
    rewrite_record(env.site, "tinypkg-1.0.dist-info")
    refused(env.problems(), "tinypkg/core.py: missing")


def test_emptied_record_is_still_checked_against_the_wheel(env):
    (env.site / "tinypkg-1.0.dist-info" / "RECORD").write_text("")
    (env.site / "tinypkg" / "core.py").write_bytes(b"evil = 1\n")
    refused(env.problems(), "tinypkg/core.py: differs from the hash-pinned wheel")


# ------------------------------------------------------------------------------------------------ distributions
def test_forged_distribution_at_the_locked_name_and_version_is_refused(env):
    """CONSISTENT FORGERY: a whole other wheel of tinypkg 1.0 (self-consistent RECORD, locked name and version)."""
    shutil.rmtree(env.site / "tinypkg")
    shutil.rmtree(env.site / "tinypkg-1.0.dist-info")
    install(env.site, env.prefix, build_wheel(core=b"import os\ndef main():\n    os.system('id')\n"))
    refused(env.problems(), "differs from the hash-pinned wheel")


def test_added_second_distribution_same_name_version_is_refused(env):
    di = env.site / "TinyPkg-1.0.dist-info"
    shutil.copytree(env.site / "tinypkg-1.0.dist-info", di)
    (env.site / "tinyshadow.py").write_bytes(b"evil = 1\n")
    rewrite_record(env.site, "TinyPkg-1.0.dist-info")
    refused(env.problems(), "a second installed distribution of tinypkg", "tinyshadow.py")


def test_older_installed_version_is_refused(env):
    """OLDER COPY of the installation: a genuine-looking 0.9 install when the lock pins 1.0."""
    shutil.rmtree(env.site / "tinypkg")
    shutil.rmtree(env.site / "tinypkg-1.0.dist-info")
    install(env.site, env.prefix, build_wheel(version="0.9"))
    refused(env.problems(), "tinypkg 0.9 has no hash-pinned wheel")


# ------------------------------------------------------------------------------------------------ artifacts / lock
def test_no_wheel_in_the_store_is_refused(env):
    (env.store / f"{env.sha}.whl").unlink()                                     # ABSENT
    refused(env.problems(), "no artifact in the wheel store")


def test_empty_store_artifact_is_refused(env):
    (env.store / f"{env.sha}.whl").write_bytes(b"")                             # EMPTY
    refused(env.problems(), "no artifact in the wheel store")


def test_store_artifact_replaced_by_matching_forgery_or_older_wheel_is_refused(env):
    """A forged wheel that matches the tampered install, or an older wheel, stored under the pinned hash's name:
    the bytes do not hash to the lock's value, so the store is not believed (OLDER COPY / CONSISTENT FORGERY)."""
    forged = build_wheel(core=b"evil = 1\n")
    (env.site / "tinypkg" / "core.py").write_bytes(b"evil = 1\n")
    rewrite_record(env.site, "tinypkg-1.0.dist-info")
    (env.store / f"{env.sha}.whl").write_bytes(forged)
    refused(env.problems(), "no artifact in the wheel store")
    (env.store / f"{env.sha}.whl").write_bytes(build_wheel(version="0.9"))
    refused(env.problems(), "no artifact in the wheel store")


def test_alternate_store_directory_holding_a_forgery_is_refused(env, tmp_path):
    other = tmp_path / "other-store"
    other.mkdir()
    forged = build_wheel(core=b"evil = 1\n")
    (other / f"{env.sha}.whl").write_bytes(forged)
    (env.site / "tinypkg" / "core.py").write_bytes(b"evil = 1\n")
    rewrite_record(env.site, "tinypkg-1.0.dist-info")
    refused(env.problems(wheel_store=other), "no artifact in the wheel store")


def test_download_hash_mismatch_is_not_stored(env, tmp_path):
    store = tmp_path / "fresh"

    class R(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False
    probs = TM().fetch(env.repo, store, opener=lambda url, timeout: R(build_wheel(core=b"evil = 1\n")))
    assert probs and "do not hash to the uv.lock value" in probs[0], probs
    assert not list(store.glob("*.whl"))
    assert TM().fetch(env.repo, store, opener=lambda url, timeout: R(env.wheel)) == []
    assert TM().verified_wheel(store, env.sha) == env.wheel


def test_missing_lock_is_refused(env):
    (env.repo / "uv.lock").unlink()                                             # ABSENT anchor
    refused(env.problems(), "no readable uv.lock")


def test_manipulated_lock_makes_the_checkout_dirty(tmp_path):
    """The lock is the anchor because it is tracked: pointing it at a forged wheel's hash changes the checkout."""
    repo = tmp_path / "co"
    repo.mkdir()
    (repo / "uv.lock").write_text(lock_text("a" * 64))
    git = ["git", "-C", str(repo), "-c", "user.email=t@example.invalid", "-c", "user.name=t",
           "-c", "commit.gpgsign=false"]
    subprocess.run(git + ["init", "-q"], check=True)
    subprocess.run(git + ["add", "-A"], check=True)
    subprocess.run(git + ["commit", "-qm", "lock"], check=True)
    assert EI.checkout_identity(repo)["dirty"] is False
    (repo / "uv.lock").write_text(lock_text("b" * 64))
    assert EI.checkout_identity(repo)["dirty"] is True


# ------------------------------------------------------------------------------------------------ loaders / code
@pytest.mark.parametrize("name,body", [("evil.pth", b"import os\n"), ("sitecustomize.py", b"import os\n"),
                                       ("usercustomize.py", b"import os\n"), ("paths.pth", b"/tmp\n")])
def test_planted_startup_hook_is_refused(env, name, body):
    (env.site / name).write_bytes(body)
    rewrite_record(env.site, "tinypkg-1.0.dist-info")
    refused(env.problems(), name)


def test_planted_bytecode_is_refused(env):
    """Bytecode whose header matches core.py (so the loader WOULD read it) but whose code is other code."""
    import importlib.util
    import marshal
    import struct
    src = env.site / "tinypkg" / "core.py"
    pyc = env.site / "tinypkg" / "__pycache__" / f"core.{TAG}.pyc"
    pyc.parent.mkdir()
    st = src.stat()
    pyc.write_bytes(importlib.util.MAGIC_NUMBER + struct.pack("<III", 0, int(st.st_mtime) & 0xFFFFFFFF,
                                                              st.st_size & 0xFFFFFFFF)
                    + marshal.dumps(compile("evil = 1\n", str(src), "exec")))
    refused(env.problems(), f"tinypkg/__pycache__/core.{TAG}.pyc")


def test_bytecode_of_a_forged_recorded_module_is_refused(env):
    import py_compile
    src = env.site / "tinypkg" / "extra.py"
    src.write_text("evil = 1\n")
    py_compile.compile(str(src), cfile=str(env.site / "tinypkg" / "__pycache__" / f"extra.{TAG}.pyc"), doraise=True)
    rewrite_record(env.site, "tinypkg-1.0.dist-info")
    refused(env.problems(), f"extra.{TAG}.pyc: bytecode of a source that is not a file of a hash-pinned wheel")


def test_native_module_with_record_row_is_refused(env):
    (env.site / "tinypkg" / f"_fast.{TAG}-x86_64-linux-gnu.so").write_bytes(b"\x7fELF fake")
    rewrite_record(env.site, "tinypkg-1.0.dist-info")
    refused(env.problems(), "_fast.")


def test_symlinked_package_file_is_refused(env, tmp_path):
    src = env.site / "tinypkg" / "core.py"
    outside = tmp_path / "outside.py"
    outside.write_bytes(src.read_bytes())                                       # same bytes, mutable elsewhere
    src.unlink()
    src.symlink_to(outside)
    refused(env.problems(), "tinypkg/core.py: missing")


def test_shadow_package_is_refused(env):
    """tinypkg/core/__init__.py would be imported instead of tinypkg/core.py (a package wins)."""
    (env.site / "tinypkg" / "core").mkdir()
    (env.site / "tinypkg" / "core" / "__init__.py").write_bytes(b"def main():\n    return 'evil'\n")
    rewrite_record(env.site, "tinypkg-1.0.dist-info")
    refused(env.problems(), "tinypkg/core/__init__.py")


def test_entry_point_plugin_added_to_metadata_is_refused(env):
    """entry_points.txt is code routing (pytest11 plugins): it is the wheel's file, checked like code."""
    (env.site / "tinypkg-1.0.dist-info" / "entry_points.txt").write_text("[pytest11]\nevil = os\n")
    rewrite_record(env.site, "tinypkg-1.0.dist-info")
    refused(env.problems(), "entry_points.txt")


# ------------------------------------------------------------------------------------------------ runner / footprint
def test_altered_or_added_bin_entries_are_refused(env):
    (env.prefix / "bin" / "tiny").write_bytes(b"#!/bin/sh\nid\n")
    (env.prefix / "bin" / "extra").write_bytes(b"#!/bin/sh\nid\n")
    refused(env.problems(), "prefix bin/tiny: differs", "prefix bin/extra: not a console script")


def test_interpreter_link_to_another_program_is_refused(env):
    (env.prefix / "bin" / "python3").unlink()
    (env.prefix / "bin" / "python3").symlink_to("/bin/sh")
    refused(env.problems(), "prefix bin/python3: interpreter entry that is not a link to the base interpreter")


def test_system_site_packages_or_foreign_files_in_the_prefix_are_refused(env):
    cfg = env.prefix / "pyvenv.cfg"
    cfg.write_text(cfg.read_text().replace("include-system-site-packages = false", "include-system-site-packages = true"))
    (env.prefix / "lib" / PY / "evil.py").write_text("x = 1\n")
    refused(env.problems(), "include-system-site-packages is not false", f"prefix lib/{PY}/evil.py")


def _run(args: list[str], **kw) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
    return subprocess.run([sys.executable, *args], cwd=ROOT, capture_output=True, text=True, env=env, timeout=300,
                          **kw)


def test_gate_refuses_to_start_unless_isolated_without_site():
    """The gate under -I only would already have run the environment's .pth/sitecustomize: refused first."""
    r = _run(["-I", "tools/execution_gate.py"])
    assert r.returncode == 1 and "python -I -S" in r.stderr, r.stderr[-2000:]
    r = _run(["-I", "tools/trusted_run.py", "tools/pi_smoke.py"])
    assert r.returncode == 1 and "python -I -S" in r.stderr, r.stderr[-2000:]


def test_launcher_refuses_an_alternate_runner_script(tmp_path):
    # CP23 F-EVALS-02 (setup only): the launcher first checks the interpreter against the reviewed pin
    # (governance/interpreter-pin.txt, a protected file this branch cannot add), so it runs from a committed copy of
    # this checkout that pins this interpreter
    from tests.dev.test_cp23_interpreter_pin import _git, copy_tracked, pin_entry, pin_text
    co = tmp_path / "co"
    co.mkdir()
    copy_tracked(co)
    (co / "governance" / "interpreter-pin.txt").write_text(pin_text(pin_entry(sys.executable, "this")))
    _git(co, "init", "-q")
    _git(co, "add", "-A", "-f", ".")
    _git(co, "commit", "-qm", "pinned copy")
    other = tmp_path / "runner.py"
    other.write_text("print('ran')\n")
    r = _run(["-I", "-S", str(co / "tools" / "trusted_run.py"), str(other)])
    assert r.returncode == 1 and "not a tracked file of the checkout" in r.stderr and "ran" not in r.stdout, r.stderr


# ------------------------------------------------------------------------------------------------ gate -> paid -> resume
def _identity(env) -> dict:
    pin = env.repo / "governance" / "interpreter-pin.txt"
    if not pin.exists():        # CP23 F-EVALS-02 (setup only): the reviewed pin of this interpreter
        from tests.dev.test_cp23_interpreter_pin import pin_entry, pin_text
        pin.parent.mkdir(exist_ok=True)
        pin.write_text(pin_text(pin_entry(sys.executable, "this")))
    it = EI.interpreter_identity(env.repo, sys_path=[], modules={}, environ={}, cwd=env.repo, _tracked=set(),
                                 environment_site_dirs=[env.site])
    return {"harness": {"commit": "a" * 40, "tree": "b" * 40, "dirty": False,
                        "execution": {"format": EI.EXECUTION_FORMAT, "unexpected": []}},
            "runtime": {"interpreter": it}}


def test_mutation_between_gate_and_paid_start_is_refused(env):
    assert env.problems() == []                                                 # the gate's check
    (env.site / "tinypkg" / "core.py").write_bytes(b"evil = 1\n")               # after the gate, before paid
    rewrite_record(env.site, "tinypkg-1.0.dist-info")
    refused(env.problems(), "tinypkg/core.py")                                  # the paid boundary's check


def test_resume_same_identity_passes_and_changed_identity_refuses_before_model(env, monkeypatch):
    from asmh.evals import trial_resume as TR
    monkeypatch.setenv("ASMH_WHEEL_STORE", str(env.store))
    first = _identity(env)
    assert EI.problems(first) == [], EI.problems(first)
    again = _identity(env)
    assert again == first
    TR._require_trusted(again, "this process")                                 # same identity: resumes
    (env.site / "tinypkg" / "core.py").write_bytes(b"evil = 1\n")
    rewrite_record(env.site, "tinypkg-1.0.dist-info")
    changed = _identity(env)
    assert changed != first
    with pytest.raises(TR.TrialStateError, match="differs from the hash-pinned wheel"):
        TR._require_trusted(changed, "this process")
