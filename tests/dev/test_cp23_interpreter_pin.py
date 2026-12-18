"""CP23 full review F-EVALS-02: the execution gate trusted the interpreter and standard library it runs in. One line
planted in a copied interpreter's ``json/__init__.py`` passed ``python -I -S tools/execution_gate.py`` (exit 0) and
ran inside the gate (reviewer's probe /tmp/w23-full-probe/evals/probe_f2_unanchored_interpreter.sh, adapted here as
``test_reviewer_probe_planted_stdlib_in_a_copied_interpreter_is_refused_before_it_runs``).

Fix: the expected interpreter identity comes from a reviewed pin, not from the running interpreter
(asmh.evals.interpreter_pin, tools/interpreter_pin.py, tools/verify_interpreter_pin.sh).

TRUST ANCHOR (owner standing rule). What the check trusts, and who can write it:
* ``governance/interpreter-pin.txt`` of the checkout: per allowed interpreter its real executable path, version,
  bytecode tag, base prefix, installation roots and a manifest digest of every entry and file (link targets
  included), produced by ``tools/interpreter_pin.py make`` from independent provenance (python-build-standalone
  release archive + its SHA256SUMS hash; Debian md5sums/conffiles for the system Python). Writer: the owner, by a
  reviewed change to the protected governance tree at the trusted ref. The checkout identity binds it to the commit;
  the workflow step checks it with git before any Python runs.
* the interpreter installation bytes: compared, never trusted. Writer: root (system Python) or the runner user
  (uv-managed Python under ~/.local/share/uv: the F-EVALS-02 attacker).
* the separate tools of the workflow step (sh, git, find, sort, xargs, sha256sum, awk, readlink): root-owned runner
  image. This is the ROOT of trust: inside Python, a fully compromised interpreter can lie about itself; the
  in-process check (built-ins ``sys``/``posix``/``_sha2`` only, before any other import) refuses a planted standard
  library before it runs, but the start-up modules (``encodings``...) and the executable ran before it.
Probes (each below): ABSENT pin, EMPTY pin, OLDER pin (rollback to a previously committed pin with the older
interpreter state), ALTERED TOGETHER WITH ITS OWN METADATA (planted stdlib + the checkout's pin rewritten to match;
a pin inside the interpreter's own tree), ALTERNATE path/interpreter (identical bytes at another path, the system
interpreter, a venv whose ``home`` points to a planted copy).

Scratch only: the uv-managed CPython is COPIED to a temporary directory before anything is planted (files are always
replaced, never edited in place: a hard-linked copy must never change the original). No network (offline uv sync
from the uv cache; wheels from the verified store), no model, no key.
"""
import os
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.evals import execution_identity as EI
from asmh.evals import interpreter_pin as IP

ROOT = Path(__file__).resolve().parents[2]
UV = shutil.which("uv") or "/root/.local/bin/uv"
# the uv-managed CPython this suite COPIES (whichever interpreter runs the tests: the dev venv or a system-Python venv)
_RUNNING = Path(os.path.realpath(getattr(sys, "_base_executable", None) or sys.executable))
_XY = f"{sys.version_info[0]}.{sys.version_info[1]}"
_UV_DIR = Path.home() / ".local" / "share" / "uv" / "python"


def _uv_pythons() -> list[Path]:
    return sorted(Path(os.path.realpath(p)) for p in _UV_DIR.glob(f"cpython-{_XY}.*-linux-*/bin/python{_XY}"))


def _ensure_uv_python() -> list[Path]:
    """TEST SETUP: the suite plants into a COPY of a uv-managed CPython (python-build-standalone, relocatable). GitHub
    CI runs the tests with Ubuntu's system Python and has none, so install one into uv's own directory (never the
    interpreter running the tests, never /usr); refused if uv cannot provide it."""
    found = _uv_pythons()
    if not found and (shutil.which(UV) or Path(UV).is_file()):
        env = {k: v for k, v in os.environ.items() if not k.startswith(("UV_PYTHON_DOWNLOADS", "UV_OFFLINE"))}
        subprocess.run([UV, "python", "install", _XY, "--install-dir", str(_UV_DIR)], capture_output=True, text=True,
                       env=env, timeout=600)
        found = _uv_pythons()
        for py in found:   # settle it like a used interpreter: its stdlib bytecode caches exist before any pin is taken
            subprocess.run([str(py), "-I", "-m", "compileall", "-q", "-j0", str(py.parent.parent / "lib" / f"python{_XY}")],
                           capture_output=True, timeout=900)
    return found


_UV_PYS = [] if "/uv/python/" in str(_RUNNING) else _ensure_uv_python()
UV_PY = _RUNNING if "/uv/python/" in str(_RUNNING) else (_UV_PYS[-1] if _UV_PYS else _RUNNING)
WHEELS = Path(os.environ.get("ASMH_WHEEL_STORE") or Path.home() / ".cache" / "asmh-wheels")
PLANT = ("json/__init__.py", "pathlib.py", "subprocess.py", "tomllib/__init__.py")


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), "-c", "user.email=t@example.invalid", "-c", "user.name=t",
                           "-c", "commit.gpgsign=false", *args], check=True, capture_output=True, text=True).stdout


def pin_entry(exe: str, label: str) -> str:
    """A pin entry for the interpreter `exe` as it is now (TEST SETUP: it stands for the owner-reviewed pin that
    tools/interpreter_pin.py make produces from provenance)."""
    exe = os.path.realpath(exe)
    q = subprocess.run([exe, "-I", "-S", "-c", "import sys;print(sys.version.split()[0]);"
                        "print(sys.implementation.cache_tag);print(sys.base_prefix)"],
                       capture_output=True, text=True, check=True).stdout.split("\n")
    base = os.path.realpath(q[2])
    if IP.inside(exe, base) and base != "/usr":
        roots = [base]
    else:
        roots = [exe, os.path.realpath(os.path.join(os.path.dirname(os.path.dirname(exe)), "lib",
                                                    os.path.basename(exe)))]
    digest, n, problems = IP.manifest_sha256(roots)
    assert not problems, problems
    return "\n".join(["[interpreter]", f"label = {label}", "kind = " + ("standalone" if len(roots) == 1 else "system"),
                      f"version = {q[0]}", f"cache_tag = {q[1]}", f"executable = {exe}", f"base_prefix = {base}",
                      *[f"root = {r}" for r in roots], f"files = {n}", f"manifest_sha256 = {digest}"]) + "\n"


def pin_text(*entries: str) -> str:
    return f"# test pin\nformat = {IP.FORMAT}\n" + "".join(entries)


def replace_file(p: Path, data: bytes) -> None:
    """Write by replacement (a new inode): a hard-linked copy never changes its original."""
    tmp = p.with_name(p.name + ".asmh-tmp")
    tmp.write_bytes(data)
    os.replace(tmp, p)


def copy_tracked(dst: Path) -> None:
    raw = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-z", "-c", "-o", "--exclude-standard"], check=True,
                         capture_output=True).stdout
    for rel in filter(None, raw.decode().split("\0")):
        src = ROOT / rel
        if not (src.exists() or src.is_symlink()) or rel.startswith(("governance/interpreter-pin", ".venv/")):
            continue
        d = dst / rel
        d.parent.mkdir(parents=True, exist_ok=True)
        if src.is_symlink():
            os.symlink(os.readlink(src), d)
        else:
            shutil.copy2(src, d)


def uv_venv(checkout: Path, venv: Path, python: Path) -> Path:
    # TEST SETUP: a fresh `uv sync --frozen` (every wheel hash-checked against uv.lock); the cache location is kept
    # (GitHub's setup-uv sets UV_CACHE_DIR) and missing wheels may be fetched, as CI's own `uv sync` does
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PYTHON", "VIRTUAL_ENV", "UV_"))}
    if os.environ.get("UV_CACHE_DIR"):
        env["UV_CACHE_DIR"] = os.environ["UV_CACHE_DIR"]
    env.update(UV_PROJECT_ENVIRONMENT=str(venv), UV_PYTHON_DOWNLOADS="never")
    r = subprocess.run([UV, "sync", "--frozen", "--python", str(python)], cwd=checkout, capture_output=True,
                       text=True, env=env, timeout=600)
    assert r.returncode == 0, r.stderr[-3000:]
    return venv / "bin" / "python"


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    if not (UV_PY.is_file() and IP.inside(str(UV_PY), str(Path.home() / ".local" / "share" / "uv" / "python"))):
        pytest.fail(f"this suite needs the uv-managed CPython (running: {UV_PY})")
    from asmh.evals import trusted_manifest as TM
    assert not TM.fetch(ROOT, WHEELS), "wheel store"                 # setup: verified against the lock
    base = tmp_path_factory.mktemp("cp23-pin")
    py = base / "py"
    shutil.copytree(UV_PY.parent.parent, py, symlinks=True)          # a COPY: nothing is planted in uv's own tree
    exe = py / "bin" / UV_PY.name
    checkout = base / "checkout"
    checkout.mkdir()
    copy_tracked(checkout)
    (checkout / "governance").mkdir(exist_ok=True)
    pin = checkout / "governance" / "interpreter-pin.txt"
    _git(checkout, "init", "-q")
    # an OLDER reviewed pin first (an older interpreter state: one more stdlib file), then the current one
    old_file = py / "lib" / f"python{sys.version_info[0]}.{sys.version_info[1]}" / "_asmh_older_build.py"
    old_file.write_bytes(b"OLDER = 1\n")
    older = pin_text(pin_entry(str(exe), "copied-cpython-older"))
    old_file.unlink()
    pin.write_text(older)
    _git(checkout, "add", "-A", "-f", ".")
    _git(checkout, "commit", "-qm", "older pin")
    current = pin_text(pin_entry(str(exe), "copied-cpython"))
    pin.write_text(current)
    _git(checkout, "add", "-A", "-f", ".")
    _git(checkout, "commit", "-qm", "current pin")
    venv = base / "venv"
    python = uv_venv(checkout, venv, exe)
    return SimpleNamespace(base=base, py=py, exe=exe, checkout=checkout, pin=pin, venv=venv, python=python,
                           older=older, current=current, old_file=old_file,
                           stdlib=py / "lib" / f"python{sys.version_info[0]}.{sys.version_info[1]}")


@pytest.fixture
def w(world):
    """The world restored after each test: the checkout at its commit, the copied interpreter's planted files
    restored, markers removed."""
    saved = {rel: (world.stdlib / rel).read_bytes() for rel in PLANT}
    yield world
    for rel, data in saved.items():
        if (world.stdlib / rel).read_bytes() != data:
            replace_file(world.stdlib / rel, data)
    if world.old_file.exists():
        world.old_file.unlink()
    _git(world.checkout, "checkout", "-q", "--", ".")
    _git(world.checkout, "clean", "-qfdx")
    for m in world.base.glob("PLANTED_*"):
        m.unlink()


def plant(w, stdlib: Path | None = None) -> list[Path]:
    """One line appended (by replacement) to each of several standard-library modules the gate would import after
    its check; each writes a marker file when it runs."""
    markers = []
    for i, rel in enumerate(PLANT):
        f = (stdlib or w.stdlib) / rel
        marker = w.base / f"PLANTED_{i}"
        markers.append(marker)
        replace_file(f, f.read_bytes() + f"\nimport posix as _p\n_fd = _p.open({str(marker)!r}, _p.O_CREAT | "
                     f"_p.O_WRONLY, 0o644)\n_p.write(_fd, b'planted {rel} ran')\n_p.close(_fd)\n".encode())
    return markers


def gate(w, python: Path | None = None, tool: str = "tools/execution_gate.py", *extra: str, env: dict | None = None):
    e = {k: v for k, v in os.environ.items() if not k.startswith(("PYTHON", "VIRTUAL_ENV"))}
    e.update(env or {})
    return subprocess.run([str(python or w.python), "-I", "-S", "-X", f"pycache_prefix={w.base / 'pyc'}", tool,
                           "--wheels", str(WHEELS), *extra], cwd=w.checkout, capture_output=True, text=True, env=e,
                          timeout=600)


def shell_step(w, python: Path | None = None):
    return subprocess.run(["sh", "tools/verify_interpreter_pin.sh", str(python or w.python)], cwd=w.checkout,
                          capture_output=True, text=True, timeout=600)


# ------------------------------------------------------------------------------------------------ positive control
def test_positive_control_the_pinned_interpreter_passes_the_shell_step_and_the_gate(w):
    s = shell_step(w)
    assert s.returncode == 0 and "is the pinned interpreter" in s.stdout, s.stderr
    r = gate(w)
    assert r.returncode == 0, r.stderr[-3000:]
    import json
    ident = json.loads(r.stdout)["interpreter"]
    assert ident["pin"]["label"] == "copied-cpython" and len(ident["pin"]["manifest_sha256"]) == 64


def test_the_shell_manifest_is_the_python_manifest_byte_for_byte(w):
    """The workflow step's coreutils pipeline (manifest_shell) and the in-process digest agree (system Python too)."""
    for roots in ([str(w.py)], ["/usr/bin/python3.12", "/usr/lib/python3.12"]):
        if not all(os.path.exists(r) for r in roots):
            continue
        sh = subprocess.run(["sh", "-c", IP.manifest_shell(), "sh", *roots], capture_output=True, text=True,
                            check=True).stdout.split()[0]
        assert sh == IP.manifest_sha256(roots)[0]


# ------------------------------------------------------------------------------------------------ the reviewer's probe
def test_reviewer_probe_planted_stdlib_in_a_copied_interpreter_is_refused_before_it_runs(w):
    markers = plant(w)
    r = gate(w)
    assert r.returncode == 1, (r.returncode, r.stdout[-500:], r.stderr[-2000:])
    assert "differs from its pin copied-cpython" in r.stderr, r.stderr[-2000:]
    assert not any(m.exists() for m in markers), [m.read_text() for m in markers if m.exists()]
    t = gate(w, None, "tools/trusted_run.py", "tools/pi_smoke.py")
    assert t.returncode == 1 and "differs from its pin" in t.stderr, t.stderr[-2000:]
    assert not any(m.exists() for m in markers)
    s = shell_step(w)
    assert s.returncode == 1 and "differs from its pin" in s.stderr, s.stderr


def test_planted_stdlib_is_refused_by_the_in_process_identity_too(w):
    """The paid boundary's own check (require_trusted -> interpreter_identity) compares with the pin: measured
    statically here (no planted code is imported)."""
    plant(w)
    probs, entry = IP.check_running(str(w.checkout), executable=str(w.exe))
    assert entry is not None and any("differs from its pin" in p for p in probs), probs


def test_an_added_or_removed_stdlib_file_is_refused(w):
    replace_file(w.stdlib / "sitecustomize.py", b"import os\n")
    try:
        r = shell_step(w)
        assert r.returncode == 1 and "differs from its pin" in r.stderr
        probs, _ = IP.check_running(str(w.checkout), executable=str(w.exe))
        assert any("differs from its pin" in p for p in probs), probs
    finally:
        (w.stdlib / "sitecustomize.py").unlink()
    gone = w.stdlib / "this.py"
    data = gone.read_bytes()
    gone.unlink()
    try:
        probs, _ = IP.check_running(str(w.checkout), executable=str(w.exe))
        assert any("differs from its pin" in p for p in probs), probs
    finally:
        replace_file(gone, data)


# ------------------------------------------------------------------------------------------------ trust-anchor probes
def test_absent_pin_is_refused(w):
    w.pin.unlink()
    r = gate(w)
    assert r.returncode == 1 and "no interpreter pin governance/interpreter-pin.txt" in r.stderr, r.stderr[-2000:]
    s = shell_step(w)
    assert s.returncode == 1 and "no interpreter pin" in s.stderr


@pytest.mark.parametrize("body,why", [("", "not an asmh-interpreter-pin/1 pin"),
                                      (f"format = {IP.FORMAT}\n", "pins no interpreter (empty)"),
                                      (f"format = {IP.FORMAT}\n[interpreter]\nlabel = x\n", "has no")])
def test_empty_or_hollow_pin_is_refused(w, body, why):
    w.pin.write_text(body)
    r = gate(w)
    assert r.returncode == 1 and why in r.stderr, r.stderr[-2000:]
    s = shell_step(w)
    assert s.returncode == 1


def test_older_pin_with_the_older_interpreter_state_is_refused(w):
    """Rollback: the previously committed (genuine, older) pin and the interpreter state it pinned. The in-process
    pin check alone would accept the pair; the checkout identity refuses the pin that differs from the commit, and the
    workflow step refuses it before Python runs."""
    w.old_file.write_bytes(b"OLDER = 1\n")
    # the CURRENT pin refuses the older interpreter state
    r = gate(w)
    assert r.returncode == 1 and "differs from its pin copied-cpython" in r.stderr, r.stderr[-2000:]
    # the older pin restored with it: refused (not the committed pin)
    w.pin.write_text(_git(w.checkout, "show", "HEAD~1:governance/interpreter-pin.txt"))
    assert w.pin.read_text() == w.older
    r = gate(w)
    assert r.returncode == 1 and "governance/interpreter-pin.txt: tracked file differs from the commit" in r.stderr, \
        r.stderr[-2000:]
    s = shell_step(w)
    assert s.returncode == 1 and "differs from the commit" in s.stderr, s.stderr


def test_planted_stdlib_with_a_consistently_forged_pin_is_refused(w):
    """Altered together with its own metadata: the stdlib is planted AND the checkout's pin rewritten to the planted
    installation's exact digest, label, version and paths. The workflow step (the root of trust) refuses it before
    any Python runs; the gate refuses it too (the pin is not the committed one). Honest limit: inside the gate the
    forged pin matches, so the planted modules run before the checkout identity refuses: only the Python-free step
    prevents that, which is why it is the root of trust."""
    plant(w)
    w.pin.write_text(pin_text(pin_entry(str(w.exe), "copied-cpython")))
    s = shell_step(w)
    assert s.returncode == 1 and "differs from the commit" in s.stderr, s.stderr
    r = gate(w)
    assert r.returncode == 1 and "governance/interpreter-pin.txt: tracked file differs from the commit" in r.stderr, \
        r.stderr[-2000:]


def test_a_pin_in_the_interpreters_own_tree_or_named_by_the_environment_is_ignored(w):
    markers = plant(w)
    forged = pin_text(pin_entry(str(w.exe), "copied-cpython"))
    for d in (w.py, w.py / "governance", w.venv, w.venv / "governance"):
        d.mkdir(exist_ok=True)
        (d / "interpreter-pin.txt").write_text(forged)
    try:
        r = gate(w, env={"ASMH_INTERPRETER_PIN": str(w.py / "interpreter-pin.txt")})
        assert r.returncode == 1 and "differs from its pin copied-cpython" in r.stderr, r.stderr[-2000:]
        assert not any(m.exists() for m in markers)
    finally:
        for d in (w.py, w.venv):
            (d / "interpreter-pin.txt").unlink()
            (d / "governance" / "interpreter-pin.txt").unlink()
            (d / "governance").rmdir()


def test_identical_bytes_at_an_alternate_path_are_refused(w):
    other = w.base / "py-alt"
    if not other.exists():
        subprocess.run(["cp", "-al", str(w.py), str(other)], check=True)     # hard links of the SCRATCH copy
    venv = uv_venv(w.checkout, w.base / "venv-alt", other / "bin" / w.exe.name)
    try:
        r = gate(w, venv)
        assert r.returncode == 1 and "is not pinned in governance/interpreter-pin.txt" in r.stderr, r.stderr[-2000:]
        s = shell_step(w, venv)
        assert s.returncode == 1 and "is not pinned" in s.stderr, s.stderr
    finally:
        _git(w.checkout, "clean", "-qfdx")


def test_another_interpreter_is_refused(w):
    """The system interpreter (a different, unpinned installation) through a plain venv."""
    if not Path("/usr/bin/python3.12").is_file():
        pytest.fail("needs /usr/bin/python3.12")
    venv = w.base / "venv-sys"
    if not venv.exists():
        subprocess.run(["/usr/bin/python3.12", "-m", "venv", "--without-pip", str(venv)], check=True)
    r = gate(w, venv / "bin" / "python")
    assert r.returncode == 1 and "/usr/bin/python3.12 is not pinned" in r.stderr, r.stderr[-2000:]
    s = shell_step(w, venv / "bin" / "python")
    assert s.returncode == 1 and "is not pinned" in s.stderr


def test_a_venv_whose_home_names_a_planted_copy_is_refused(w):
    """Alternate route: bin/python links the pinned executable, but pyvenv.cfg `home` names a planted copy. CPython
    3.12 locates the standard library from the resolved executable here (sys.path stays in the pinned copy, so the
    planted modules never run, and the gate refuses the foreign venv); the workflow step refuses the mismatched
    `home` before Python runs, whatever a future getpath does with it."""
    evil = w.base / "py-evil"
    if not evil.exists():
        subprocess.run(["cp", "-al", str(w.py), str(evil)], check=True)      # planted below by replacement only
    markers = plant(w, evil / "lib" / w.stdlib.name)
    venv = w.base / "venv-home"
    if venv.exists():
        shutil.rmtree(venv)
    shutil.copytree(w.venv, venv, symlinks=True)
    cfg = venv / "pyvenv.cfg"
    cfg.write_text("".join(f"home = {evil / 'bin'}\n" if x.startswith("home") else x + "\n"
                           for x in cfg.read_text().splitlines()))
    r = gate(w, venv / "bin" / "python")
    assert r.returncode == 1 and "refused:" in r.stderr, r.stderr[-2000:]
    assert not any(m.exists() for m in markers)
    s = shell_step(w, venv / "bin" / "python")
    assert s.returncode == 1 and "pyvenv.cfg home" in s.stderr, s.stderr


# ------------------------------------------------------------------------------------------------ units
@pytest.mark.parametrize("edit,why", [
    (lambda e: "format = other/1\n", "not an asmh-interpreter-pin/1"),
    (lambda e: "format = {F}\n[interpreter]\nlabel = a\nbogus = 1\n", "unknown key"),
    (lambda e: "format = {F}\n" + e + e, "two pinned interpreters"),
    (lambda e: "format = {F}\n" + e.replace("root = /x", "root = /x\nroot = /x/y"), "overlapping roots"),
    (lambda e: "format = {F}\n" + e.replace("files = 1", "files = one"), "malformed"),
    (lambda e: "format = {F}\n" + e.replace("root = /x", "root = x"), "not an absolute path"),
])
def test_malformed_pins_are_refused(edit, why):
    e = ("[interpreter]\nlabel = a\nkind = system\nversion = 3.12.3\ncache_tag = cpython-312\nexecutable = /x/python\n"
         "base_prefix = /x\nroot = /x\nfiles = 1\nmanifest_sha256 = " + "0" * 64 + "\n")
    with pytest.raises(IP.PinError, match=why):
        IP.parse(edit(e).replace("{F}", IP.FORMAT))


def test_a_recorded_identity_without_a_pin_verdict_is_refused():
    """problems() no longer accepts an interpreter that only measured itself (a record from before the pin)."""
    ident = {"harness": {"commit": "a" * 40, "tree": "b" * 40, "dirty": False,
                         "execution": {"format": EI.EXECUTION_FORMAT, "unexpected": []}},
             "runtime": {"interpreter": {"format": EI.INTERPRETER_FORMAT, "executable": "/x", "executable_sha256": "s",
                                         "version": "3.12", "prefix": "/x", "environment_sha256": "e",
                                         "stdlib_sha256": "s", "unexpected": []}}}
    assert any("interpreter pin" in p for p in EI.problems(ident))
    ident["runtime"]["interpreter"]["pin"] = {"label": "x", "manifest_sha256": "0" * 64}
    assert EI.problems(ident) == []


def test_the_pin_module_imports_only_built_ins():
    """The bootstrap check runs before any standard-library source: interpreter_pin imports built-ins only, and the
    gate and launcher import nothing else before it."""
    import ast
    for rel in ("asmh/evals/interpreter_pin.py", "tools/execution_gate.py", "tools/trusted_run.py"):
        tree = ast.parse((ROOT / rel).read_text())
        top = [n for n in tree.body if isinstance(n, (ast.Import, ast.ImportFrom))]
        names = {a.name for n in top if isinstance(n, ast.Import) for a in n.names}
        names |= {n.module for n in top if isinstance(n, ast.ImportFrom)}
        assert names <= {"sys", "posix", "_sha2", "asmh.evals", "execution_gate"}, (rel, names)
        assert all(m in sys.builtin_module_names for m in names & {"sys", "posix", "_sha2"})


# ------------------------------------------------------------------------------------------------ provenance (make)
def _tool():
    import importlib.util
    spec = importlib.util.spec_from_file_location("asmh_interpreter_pin_tool", ROOT / "tools" / "interpreter_pin.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_make_refuses_a_system_file_the_package_database_does_not_vouch_for(tmp_path):
    import hashlib
    tool = _tool()
    lib = tmp_path / "usr" / "lib" / "python3.12"
    lib.mkdir(parents=True)
    (lib / "json.py").write_bytes(b"genuine\n")
    info = tmp_path / "dpkg"
    (info / "info").mkdir(parents=True)
    rel = str(lib / "json.py").lstrip("/")
    (info / "info" / "python3.12-minimal.md5sums").write_text(
        f"{hashlib.md5(b'genuine' + bytes([10])).hexdigest()}  {rel}\n")
    (info / "status").write_text("Package: python3.12-minimal\nVersion: 3.12.3-1\n")
    assert tool.dpkg_problems([str(lib)], str(info))[0] == []
    replace_file(lib / "json.py", b"genuine\nimport evil\n")
    assert any("differs from package python3.12-minimal" in p for p in tool.dpkg_problems([str(lib)], str(info))[0])
    (lib / "json.py").write_bytes(b"genuine\n")
    (lib / "planted.py").write_bytes(b"x = 1\n")
    assert any("no Debian package owns" in p for p in tool.dpkg_problems([str(lib)], str(info))[0])


def test_make_refuses_a_standalone_installation_that_is_not_the_release_archive(tmp_path):
    import hashlib
    import io
    import tarfile
    tool = _tool()
    inst = tmp_path / "inst"
    (inst / "lib" / "python3.12" / "json").mkdir(parents=True)
    (inst / "lib" / "python3.12" / "json" / "__init__.py").write_bytes(b"genuine\n")
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        data = b"genuine\n"
        ti = tarfile.TarInfo("python/lib/python3.12/json/__init__.py")
        ti.size = len(data)
        t.addfile(ti, io.BytesIO(data))
    arc = tmp_path / "release.tar.gz"
    arc.write_bytes(buf.getvalue())
    sha = hashlib.sha256(buf.getvalue()).hexdigest()
    assert tool.archive_problems(str(inst), str(arc), sha)[0] == []
    assert "not the given" in tool.archive_problems(str(inst), str(arc), "0" * 64)[0][0]     # a forged archive
    replace_file(inst / "lib" / "python3.12" / "json" / "__init__.py", b"genuine\nimport evil\n")
    assert any("differs from the archive" in p for p in tool.archive_problems(str(inst), str(arc), sha)[0])
    (inst / "lib" / "python3.12" / "_sysconfigdata__x.py").write_bytes(b"import os\nbuild_time_vars = {}\n")
    assert any("not one literal dictionary" in p for p in tool.archive_problems(str(inst), str(arc), sha)[0])
