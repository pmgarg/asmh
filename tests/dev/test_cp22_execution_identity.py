"""Checkpoint 21 re-review CP21-04 (parent CP20-05): a persistent trial's execution identity covers what ACTUALLY
runs: the checkout as it is on disk (tracked content hashed to the commit's tree; every untracked or ignored input,
planted bytecode and code in an output location) and the interpreter that runs it (executable, environment and
standard library digests; sys.path, loaded modules and their bytecode, loader variables). A trial begins and resumes
only on a non-null, trustworthy identity, checked before any carried state is loaded or any model is called.

Reviewer's probe (reviewed a0a88b7, asmh/evals/trial_resume.py:433-452, 524-530): adding an untracked Python file
left the commit/tree/dirty identity unchanged and ``_differs`` empty, so the resume ran it.

Most of the cases run in a FIXTURE RUNTIME built like the paid runner's: a checkout holding exactly this tree's
tracked files (committed) and a virtual environment with this interpreter's installed distributions whose only path
entry is that checkout (as ``uv sync`` installs it), driven by separate ``python -I`` processes through the real
driver's own identity (tests/dev/kvm_real_model_trial.py ``_environment``), the real driver (``drive_trial`` through
tests/dev/cp21_trial_drive_drill.py, scripted double: no gateway, no network) and the paid module's import gate.
No model, no provider, no network."""
from __future__ import annotations

import json
import os
import pickle
import shutil
import subprocess
import sys
import sysconfig
import textwrap
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.evals import trial_resume as TR
from tests.dev.test_cp20_trial_identity import runner_key_file  # noqa: F401 (autouse: a per-test runner key)
from tests.dev.test_integration_flow import needs_grader

ROOT = Path(__file__).resolve().parents[2]
RES = "rm-cp22-identity"
PRJ = "prj_01J0000000000000000000000A"
INJECTED = "asmh/evals/_cp22_injected.py"
EXECUTION_FORMAT, INTERPRETER_FORMAT = "asmh-execution-identity/1", "asmh-interpreter-identity/1"
LOADER_ENV = ("LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH", "PYTHONSTARTUP", "PYTHONHOME", "PYTHONUSERBASE",
              "PYTHONEXECUTABLE", "PYTHONINSPECT", "PYTHONPLATLIBDIR", "PYTEST_ADDOPTS", "PYTEST_PLUGINS")


def EI():
    from asmh.evals import execution_identity
    return execution_identity


# ================================================================== the fixture runtime
def _git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), "-c", "user.email=t@example.invalid", "-c", "user.name=t",
                           "-c", "commit.gpgsign=false", *args], check=True, capture_output=True, text=True).stdout


def _copy_tracked(dst: Path) -> None:
    raw = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-z"], check=True, capture_output=True).stdout
    for rel in filter(None, raw.decode().split("\0")):
        src = ROOT / rel
        if not (src.exists() or src.is_symlink()):
            continue
        d = dst / rel
        d.parent.mkdir(parents=True, exist_ok=True)
        if src.is_symlink():
            os.symlink(os.readlink(src), d)
        else:
            shutil.copy2(src, d)
    # CP23 F-EVALS-02 (setup only): the reviewed interpreter pin (governance/interpreter-pin.txt, protected: the
    # owner's file at the trusted ref) of this interpreter, committed as the runner's checkout carries it
    from tests.dev.test_cp23_interpreter_pin import pin_entry, pin_text
    (dst / "governance" / "interpreter-pin.txt").write_text(pin_text(pin_entry(sys.executable, "this")))
    _git(dst, "init", "-q")
    _git(dst, "add", "-A", "-f", ".")
    _git(dst, "commit", "-qm", "cp22 fixture checkout")


def _make_venv(dst: Path, checkout: Path) -> Path:
    """A venv of this interpreter with its installed distributions; the checkout is its only extra path entry (an
    editable install of ANOTHER checkout is left out: it would be a foreign path, as the identity reports)."""
    base = getattr(sys, "_base_executable", None) or sys.executable
    subprocess.run([base, "-m", "venv", "--without-pip", str(dst)], check=True, capture_output=True)
    src = Path(sysconfig.get_paths()["purelib"])
    site = dst / "lib" / f"python{sys.version_info[0]}.{sys.version_info[1]}" / "site-packages"

    def ignore(d, names):
        out = {n for n in names if n == "__pycache__"}
        for n in names:
            if n.endswith(".pth"):
                lines = [x.strip() for x in (Path(d) / n).read_text(errors="replace").splitlines()]
                if any(x and not x.startswith(("#", "import ")) for x in lines):
                    out.add(n)               # a path entry (an editable install elsewhere)
        return out
    shutil.copytree(src, site, symlinks=True, dirs_exist_ok=True, ignore=ignore)
    (site / "_asmh_checkout.pth").write_text(f"{checkout}\n")
    # the copied editable install names ITS checkout; `uv sync` in the fixture checkout would name this one (CP22-02,
    # checkpoint 23: an editable install of another checkout is refused). Setup only, as uv writes it
    import base64
    import hashlib
    for di in site.glob("asmh-*.dist-info"):
        body = json.dumps({"url": checkout.resolve().as_uri(), "dir_info": {"editable": True}},
                          separators=(",", ":")).encode()
        (di / "direct_url.json").write_bytes(body)
        digest = base64.urlsafe_b64encode(hashlib.sha256(body).digest()).rstrip(b"=").decode()
        rows = [f"{di.name}/direct_url.json,sha256={digest},{len(body)}" if r.startswith(f"{di.name}/direct_url.json,")
                else r for r in (di / "RECORD").read_text().splitlines()]
        (di / "RECORD").write_text("\n".join(rows) + "\n")
    return dst / "bin" / "python"


@pytest.fixture(scope="module")
def runtime(tmp_path_factory):
    # CP22-02 (checkpoint 23): the environment is verified against the uv.lock's hash-pinned wheels, read from the
    # content-addressed store ($ASMH_WHEEL_STORE or ~/.cache/asmh-wheels; downloaded once and verified against the
    # lock, as the paid workflow's fetch step does). Setup only: no assertion of these tests changes.
    from asmh.evals import trusted_manifest as TM
    missing = TM.fetch(ROOT, TM.default_store())
    assert not missing, missing
    base = tmp_path_factory.mktemp("cp22-runtime")
    checkout = base / "checkout"
    checkout.mkdir()
    _copy_tracked(checkout)
    python = _make_venv(base / "venv", checkout)
    art = base / "artefacts"
    art.mkdir()
    for name, data in (("firecracker", b"fc"), ("vmlinux", b"kernel"), ("rootfs.ext4", b"rootfs"),
                       ("image-id.txt", b"sha256:" + b"5" * 64)):
        (art / name).write_bytes(data)
    return SimpleNamespace(base=base, checkout=checkout, python=python, art=art)


@pytest.fixture
def rt(runtime):
    """The fixture runtime, its checkout restored to exactly its commit after each test."""
    yield runtime
    _git(runtime.checkout, "update-index", "--no-assume-unchanged", "asmh/__init__.py")
    _git(runtime.checkout, "checkout", "-q", "--", ".")
    _git(runtime.checkout, "clean", "-qfdx")
    for f in (runtime.checkout / ".git" / "info" / "exclude",):
        if f.exists():
            f.write_text("")


def _env(rt, extra: dict | None = None) -> dict:
    drop = {"PYTHONPATH", "VIRTUAL_ENV", "ASMH_LEDGER_RUN", "ASMH_DEV_KEY_ROOT", "PYTHONPYCACHEPREFIX", *LOADER_ENV}
    env = {k: v for k, v in os.environ.items() if k not in drop}
    env.update(ASMH_PRODUCT_VM_ROOTFS=str(rt.art / "rootfs.ext4"), ASMH_RUN_STATE_ROOT=str(rt.base / "rs"))     # the runner key: this test's (runner_key_file)
    env.update(extra or {})
    return env


STEP = textwrap.dedent("""
    import json, pickle, sys
    from pathlib import Path
    from asmh.evals import trial_resume as TR
    from tests.dev import kvm_real_model_trial as K
    op, state, art, image = sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4]
    K._pi_image_id = lambda name: None if image == "none" else "sha256:" + "7" * 64
    out = {"ok": False, "loaded": False}
    def load(data):
        out["loaded"] = True
        return pickle.loads(data)
    try:
        env = K._environment("full", art, art / "rootfs.ext4", "asmh-pi-runtime:cp22-fixture")
        out["harness"] = env.harness
        out["interpreter"] = env.runtime.get("interpreter")
        if op == "begin":
            TR.begin(state, reservation="%(res)s", env=env, budget_usd=1.0, process={})
            TR.finalize(state, reservation="%(res)s", outcome="AWAITING_HUMAN", charged_usd=0.0,
                        project_id="%(prj)s", carry_bytes=pickle.dumps({"project": "%(prj)s"}))
        else:
            gen = TR.read_record(state)["generation"]
            res = TR.resume(state, reservation="%(res)s", reservation_id="%(res)s-resume-%%d" %% (gen + 1), env=env,
                            dispatch_budget_usd=1.0, process={}, store_spent_usd=lambda p: 0.0, load_carry=load)
            TR.finalize(state, reservation="%(res)s", outcome="AWAITING_HUMAN", charged_usd=0.0)
            out["recovery"] = res.recovery
        out["ok"] = True
    except Exception as exc:
        out["error"] = f"{type(exc).__name__}: {exc}"
    print("RESULT " + json.dumps(out, default=str))
""") % {"res": RES, "prj": PRJ}


def step(rt, op: str, state: Path, *, image: str = "ok", env: dict | None = None, python: Path | None = None) -> dict:
    """One process of the trial in the fixture runtime, through the real driver's identity (K._environment) and
    trial_resume's begin/resume (the carried state is loaded through a spy)."""
    r = subprocess.run([str(python or rt.python), "-I", "-c", STEP, op, str(state), str(rt.art), image],
                       cwd=rt.checkout, env=_env(rt, env), capture_output=True, text=True, timeout=600)
    lines = [x for x in r.stdout.splitlines() if x.startswith("RESULT ")]
    assert lines, r.stdout[-3000:] + r.stderr[-3000:]
    return json.loads(lines[-1][len("RESULT "):])


def record_bytes(state: Path) -> bytes | None:
    p = state / TR.IDENTITY_FILE
    return p.read_bytes() if p.exists() else None


def refused_at_begin(rt, state: Path, match: str, **kw) -> dict:
    out = step(rt, "begin", state, **kw)
    assert not out["ok"], f"the trial began on an untrusted identity: {out.get('harness')}"
    assert match in out["error"] and "trustworthy" in out["error"], out["error"]
    assert record_bytes(state) is None, "a refused begin wrote an identity record"
    return out


def refused_at_resume(rt, state: Path, match: str, **kw) -> dict:
    before = record_bytes(state)
    out = step(rt, "resume", state, **kw)
    assert not out["ok"], f"the trial resumed on an untrusted identity: {out.get('harness')}"
    assert match in out["error"], out["error"]
    assert not out["loaded"], "carried state was loaded before the refusal"
    assert record_bytes(state) == before, "a refused resume changed the identity record"
    return out


# ================================================================== the reviewer's probe and the clean continuation
def test_reviewer_probe_an_untracked_python_file_is_refused_at_resume(rt, tmp_path):
    """The reviewer's probe, through the real driver's identity (K._environment): the trial begins and continues on
    the exact committed tree, then an untracked importable Python file is added: the resume is refused before the
    carried state is loaded, naming the file. Before CP22 the identity (commit, tree, dirty) did not change,
    ``_differs`` was empty and the resume ran it."""
    state = tmp_path / "st"
    first = step(rt, "begin", state)
    assert first["ok"], json.dumps(first, indent=1)[-3000:]
    again = step(rt, "resume", state)
    assert again["ok"] and again["loaded"] and again["recovery"] == TR.ORDERLY_SUSPENSION, again
    (rt.checkout / INJECTED).write_text("print('not in the identity')\n")
    out = refused_at_resume(rt, state, INJECTED)
    assert "untracked or ignored input" in out["error"]
    rec = TR.read_record(state)
    assert rec["generation"] == 1 and rec["status"] == TR.SUSPENDED


def test_a_clean_exact_tree_continuation_keeps_one_trustworthy_identity(rt, tmp_path):
    state = tmp_path / "st"
    first = step(rt, "begin", state)
    assert first["ok"], first
    assert first["harness"]["dirty"] is False
    assert first["harness"]["execution"] == {"format": EXECUTION_FORMAT, "unexpected": []}, first["harness"]
    interp = first["interpreter"]
    assert interp["format"] == INTERPRETER_FORMAT and interp["unexpected"] == [], interp
    assert Path(interp["prefix"]) == (rt.base / "venv").resolve() and interp["environment_sha256"].startswith("sha256:")
    assert first["harness"]["commit"] == _git(rt.checkout, "rev-parse", "HEAD").strip()
    for _ in range(2):
        again = step(rt, "resume", state)
        assert again["ok"] and again["loaded"] and again["recovery"] == TR.ORDERLY_SUSPENSION, again
        assert again["harness"] == first["harness"] and again["interpreter"] == first["interpreter"]
    assert TR.read_record(state)["generation"] == 2


def test_an_untracked_importable_source_is_refused_at_start(rt, tmp_path):
    (rt.checkout / INJECTED).write_text("X = 1\n")
    refused_at_begin(rt, tmp_path / "st", INJECTED)


# ================================================================== tracked modification
def test_a_tracked_modification_is_refused_at_start_and_at_resume(rt, tmp_path):
    state = tmp_path / "st"
    assert step(rt, "begin", state)["ok"]
    target = rt.checkout / "asmh" / "__init__.py"
    target.write_text(target.read_text() + "\n# changed\n")
    out = refused_at_resume(rt, state, "different environment")
    assert out["harness"]["dirty"] is True
    refused_at_begin(rt, tmp_path / "st2", "dirty")


def test_an_index_trick_cannot_hide_a_tracked_modification(rt, tmp_path):
    """git's index is never consulted: --assume-unchanged hides a change from `git status` (the checkpoint 20
    identity), not from the content hash of the working tree against the commit's tree."""
    target = rt.checkout / "asmh" / "__init__.py"
    _git(rt.checkout, "update-index", "--assume-unchanged", "asmh/__init__.py")
    target.write_text(target.read_text() + "\nINJECTED = True\n")
    assert subprocess.run(["git", "-C", str(rt.checkout), "status", "--porcelain", "--untracked-files=no"],
                          capture_output=True, text=True).stdout == ""      # what the old identity read
    assert TR.harness_identity(rt.checkout)["dirty"] is True
    refused_at_begin(rt, tmp_path / "st", "dirty")


# ================================================================== ignored executable inputs
@pytest.mark.parametrize("rel, data", [
    ("sitecustomize.py", b"import os\n"),                       # hidden by .git/info/exclude below
    ("asmh/evals/evil.pth", b"import os\n"),
    ("asmh/evals/_speedups.cpython-312-x86_64-linux-gnu.so", b"\x7fELF"),
    ("tools/conftest_cp22/conftest.py", b"x = 1\n"),
    ("asmh/__pycache__/_cp22_orphan.cpython-312.pyc", b"\x00" * 32),
    (".venv-other/lib/python3.12/site-packages/x.py", b"x = 1\n"),
    ("build/run.sh", b"#!/bin/sh\n"),
])
def test_an_ignored_or_hidden_executable_input_is_refused(rt, tmp_path, rel, data):
    (rt.checkout / ".git" / "info").mkdir(exist_ok=True)
    (rt.checkout / ".git" / "info" / "exclude").write_text("sitecustomize.py\n*.so\n*.pth\nbuild/\n.venv-other/\n")
    p = rt.checkout / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)
    if rel == "sitecustomize.py":
        refused_at_begin(rt, tmp_path / "st", rel)
    h = EI().checkout_identity(rt.checkout)
    assert h["dirty"] is False and any(u.startswith(rel) for u in h["execution"]["unexpected"]), h
    assert EI().problems({"harness": h, "runtime": {}})


def _plant(src: Path) -> Path:
    """Bytecode beside a tracked source, with the header the loader accepts for it (its mtime and size) and other
    code: an ignored file (*.pyc) the import system would run instead of the source."""
    import importlib.util
    import marshal
    import py_compile
    pyc = Path(importlib.util.cache_from_source(str(src)))
    py_compile.compile(str(src), cfile=str(pyc), doraise=True)
    evil = compile("raise SystemExit('planted bytecode ran')\n", str(src), "exec")
    pyc.write_bytes(pyc.read_bytes()[:16] + marshal.dumps(evil))
    return pyc


def test_planted_bytecode_for_a_tracked_source_is_refused(rt, tmp_path):
    """Bytecode the interpreter compiled from the tracked source is verified and accepted; planted bytecode (same
    header, other code) for a tracked source is an injection path: refused, naming the file."""
    assert step(rt, "begin", tmp_path / "ok")["ok"]                   # the real compiled bytecode is accepted
    assert list((rt.checkout / "asmh" / "evals" / "__pycache__").glob("conductor.*.pyc"))
    _plant(rt.checkout / "tools" / "finding_register.py")
    refused_at_begin(rt, tmp_path / "st", "tools/__pycache__/finding_register")
    h = EI().checkout_identity(rt.checkout)
    assert any("bytecode that is not its tracked source's code" in u for u in h["execution"]["unexpected"]), h


def test_the_paid_module_refuses_planted_bytecode_before_it_is_ever_imported(rt, tmp_path):
    """The paid module's identity gate runs before it imports the trial's modules: bytecode planted for the
    Pi adapter (imported only after the gate) is found and refused, and never runs. Before CP22 it ran during the
    collection."""
    _plant(rt.checkout / "asmh" / "adapters" / "pi" / "adapter.py")
    r = _collect_paid_module(rt, tmp_path)
    assert "planted bytecode ran" not in r.stdout + r.stderr, r.stdout[-3000:]
    assert r.returncode != 0 and "no trustworthy execution identity" in r.stdout, r.stdout[-3000:]
    assert "asmh/adapters/pi/__pycache__/adapter" in r.stdout, r.stdout[-3000:]


# ================================================================== unexpected loaded config
def test_unexpected_config_in_the_checkout_is_refused(rt, tmp_path):
    (rt.checkout / "pytest.ini").write_text("[pytest]\naddopts = -p evil\n")
    refused_at_begin(rt, tmp_path / "st", "pytest.ini")


@pytest.mark.parametrize("var, value", [("PYTEST_PLUGINS", "evil_plugin"), ("PYTEST_ADDOPTS", "-p evil"),
                                        ("PYTHONSTARTUP", "/tmp/x.py")])
def test_a_loader_variable_is_refused(rt, tmp_path, var, value):
    refused_at_begin(rt, tmp_path / "st", f"${var}", env={var: value})


def test_sys_path_loaded_modules_and_output_locations_are_checked(rt, tmp_path, monkeypatch):
    ei = EI()
    co = rt.checkout
    tracked = ei.tracked_paths(co)
    # the environment's site directories are verified separately (test_cp22_cold_review_identity, C1-07): here the
    # sys.path, module and loader-variable checks alone, on this test process's interpreter
    ident = lambda **kw: ei.interpreter_identity(co, **{"sys_path": [str(co)], "modules": {}, "environ": {},  # noqa: E731
                                                       "_tracked": tracked, "environment_site_dirs": [],
                                                       **kw})["unexpected"]
    # checkpoint 24 (CP23-02): no site directory at all is itself refused now (before, `[]` skipped the environment);
    # these checks stay isolated from it exactly as before by stubbing the environment verification
    assert any("no site directory to verify" in u for u in ident())
    monkeypatch.setattr(ei, "environment_problems", lambda *a, **k: [])
    assert ident() == []
    (co / ".hypothesis").mkdir(exist_ok=True)
    assert any(".hypothesis" in u for u in ident(sys_path=[str(co), str(co / ".hypothesis")]))   # output dir
    assert any("/tmp/elsewhere" in u for u in ident(sys_path=[str(co), "/tmp/elsewhere"]))     # foreign path
    (co / INJECTED).write_text("X = 1\n")
    m = SimpleNamespace(__file__=str(co / INJECTED))
    assert any(INJECTED in u for u in ident(modules={"asmh.evals._cp22_injected": m}))          # loaded, untracked
    foreign = SimpleNamespace(__file__="/tmp/elsewhere/mod.py")
    assert any("outside the checkout" in u for u in ident(modules={"mod": foreign}))
    sourceless = SimpleNamespace(__file__=str(co / "asmh" / "x.pyc"))
    assert any("bytecode with no source" in u for u in ident(modules={"x": sourceless}))
    assert any("$LD_PRELOAD" in u for u in ident(environ={"LD_PRELOAD": "/tmp/x.so"}))


# ================================================================== genuine permitted output
def test_genuine_permitted_output_is_accepted_and_code_in_it_is_refused(rt, tmp_path):
    co = rt.checkout
    (co / "test-results.xml").write_text("<testsuites/>")
    (co / ".pytest_cache" / "v" / "cache").mkdir(parents=True)
    (co / ".pytest_cache" / "v" / "cache" / "lastfailed").write_text("{}")
    (co / ".hypothesis" / "examples").mkdir(parents=True)
    (co / ".hypothesis" / "examples" / "abc").write_bytes(b"\x00\x01")
    (co / "validator-report.json").write_text("{}")
    assert step(rt, "begin", tmp_path / "ok")["ok"]
    (co / ".pytest_cache" / "plugin.py").write_text("x = 1\n")
    refused_at_begin(rt, tmp_path / "st", ".pytest_cache/plugin.py")
    (co / ".pytest_cache" / "plugin.py").unlink()
    run = co / ".hypothesis" / "run"
    run.write_text("data")
    run.chmod(0o755)
    refused_at_begin(rt, tmp_path / "st2", "permitted output location")


# ================================================================== runtime identity change at start and at restore
def test_a_null_runtime_identity_is_refused_at_start(rt, tmp_path):
    refused_at_begin(rt, tmp_path / "st", "runtime.pi_image.id", image="none")


def test_a_changed_interpreter_environment_is_refused_at_restore(rt, tmp_path):
    """The venv is part of the identity: a file added to its site-packages after the trial began (here a
    sitecustomize, which every interpreter start would run) changes the environment digest: the resume is refused
    as a different environment, before anything kept is loaded."""
    state = tmp_path / "st"
    assert step(rt, "begin", state)["ok"]
    site = Path(next((rt.base / "venv" / "lib").glob("python3*/site-packages")))
    added = site / "sitecustomize.py"
    added.write_text("pass\n")
    try:
        out = refused_at_resume(rt, state, "different environment")
        assert "environment_sha256" in out["error"] or "runtime" in out["error"]
    finally:
        added.unlink()
    assert step(rt, "resume", state)["ok"]                           # restored exactly: resumes


def test_another_interpreter_is_refused_at_restore(rt, tmp_path):
    state = tmp_path / "st"
    assert step(rt, "begin", state)["ok"]
    other = _make_venv(tmp_path / "venv2", rt.checkout)
    refused_at_resume(rt, state, "different environment", python=other)


# ================================================================== invalid or missing identity
def _synthetic(**over) -> TR.Environment:
    harness = {"commit": "a" * 40, "tree": "b" * 40, "dirty": False,
               "execution": {"format": EXECUTION_FORMAT, "unexpected": []}}
    interp = {"format": INTERPRETER_FORMAT, "implementation": "cpython-312", "version": "3.12.8", "magic": "cb0d0d0a",
              "executable": "/usr/bin/python3.12", "executable_sha256": "sha256:" + "6" * 64, "prefix": "/v",
              "environment_sha256": "sha256:" + "8" * 64, "base_prefix": "/usr", "stdlib_sha256": "sha256:" + "9" * 64,
              "unexpected": [], "pin": {"label": "system-3.12.8", "manifest_sha256": "9" * 64}}  # CP23 F-EVALS-02
    base = {"harness": harness, "model_id": "claude-haiku-5-5",
            "runtime": {"pi_image": {"name": "p", "id": "sha256:" + "1" * 64}, "interpreter": interp},
            "config": {"rounds": 1}}
    for k, v in over.items():
        base[k] = v
    return TR.Environment(**base)


@pytest.mark.parametrize("change, why", [
    (lambda e: {"harness": {k: v for k, v in e.harness.items() if k != "execution"}}, "execution identity"),
    (lambda e: {"harness": {**e.harness, "execution": {"format": "x/1", "unexpected": []}}}, "execution identity"),
    (lambda e: {"harness": {**e.harness, "execution": {**e.harness["execution"], "unexpected": "none"}}},
     "execution identity"),
    (lambda e: {"harness": {**e.harness, "commit": "HEAD"}}, "object ids"),
    (lambda e: {"harness": {**e.harness, "dirty": True}}, "dirty"),
    (lambda e: {"runtime": {k: v for k, v in e.runtime.items() if k != "interpreter"}}, "interpreter identity"),
    (lambda e: {"runtime": {**e.runtime, "interpreter": {**e.runtime["interpreter"], "environment_sha256": ""}}},
     "environment_sha256"),
    (lambda e: {"runtime": {**e.runtime, "interpreter": {**e.runtime["interpreter"], "unexpected": ["x"]}}},
     "outside its identity"),
    (lambda e: {"runtime": {**e.runtime, "pi_image": {"name": "p", "id": None}}}, "null runtime identity"),
])
def test_an_invalid_or_missing_identity_never_begins(tmp_path, change, why):
    good = _synthetic()
    TR.begin(tmp_path / "ok", reservation=RES, env=good, budget_usd=1.0, process={})
    with pytest.raises(TR.TrialStateError, match=why):
        TR.begin(tmp_path / "st", reservation=RES, env=_synthetic(**change(good)), budget_usd=1.0, process={})
    assert not (tmp_path / "st" / TR.IDENTITY_FILE).exists()


def test_a_kept_record_without_a_trustworthy_identity_is_never_resumed(tmp_path):
    """A record (MAC'd with the runner key, so not a forgery) whose identity predates CP22 (no execution identity:
    commit, tree and dirty only) or was otherwise untrustworthy: the resume and the $0 allowance step refuse it
    before anything kept is loaded, even when this process's own identity is trustworthy."""
    d = tmp_path / "st"
    good = _synthetic()
    TR.begin(d, reservation=RES, env=good, budget_usd=1.0, process={})
    TR.finalize(d, reservation=RES, outcome="AWAITING_HUMAN", charged_usd=0.0, project_id=PRJ,
                carry_bytes=pickle.dumps({"project": PRJ}))
    rec = TR.read_record(d)
    old = {k: v for k, v in rec.items() if k not in ("mac", "key_id")}
    old["harness"] = {"commit": "a" * 40, "tree": "b" * 40, "dirty": False}
    TR._write_record(d, old)
    loads = []
    before = record_bytes(d)
    with pytest.raises(TR.TrialStateError, match="identity record has no trustworthy execution identity"):
        TR.resume(d, reservation=RES, reservation_id=f"{RES}-resume-1", env=good, dispatch_budget_usd=1.0, process={},
                  store_spent_usd=lambda p: 0.0, load_carry=lambda b: loads.append(b))
    assert not loads and record_bytes(d) == before
    with pytest.raises(TR.TrialStateError, match="trustworthy"):
        TR.generation_allowance(d, reservation_id=f"{RES}-resume-1", dispatch_budget_usd=1.0)


def test_a_reconciliation_cannot_accept_an_untrusted_identity(tmp_path):
    """The owner's signed reconciliation accepts a CHANGE of identity; it never makes an untrusted one trusted."""
    from asmh.evals.reviewers import OWNER_APPROVER, ReviewerRegister, ReviewerTrust, load_credential, provision
    entry = provision(tmp_path / "owner.cred", "owner-cp22", OWNER_APPROVER)
    cred = load_credential(tmp_path / "owner.cred")
    trust = ReviewerTrust(ReviewerRegister([entry]), [cred])
    d = tmp_path / "st"
    good = _synthetic()
    TR.begin(d, reservation=RES, env=good, budget_usd=1.0, process={})
    rec = TR.finalize(d, reservation=RES, outcome="AWAITING_HUMAN", charged_usd=0.0, project_id=PRJ,
                      carry_bytes=pickle.dumps({"project": PRJ}))
    bad_h = {**good.harness, "execution": {**good.harness["execution"], "unexpected": [f"{INJECTED}: untracked"]}}
    body = TR.reconciliation_body(rec, accept={"harness": {"from": rec["harness"], "to": bad_h}}, reason="r",
                                  identity=cred.identity, role=cred.role, key_id=cred.key_id)
    signed = TR.sign_reconciliation(body, cred, lambda s: TR.reconciliation_phrase(body))
    loads = []
    with pytest.raises(TR.TrialStateError, match="this process has no trustworthy execution identity"):
        TR.resume(d, reservation=RES, reservation_id=f"{RES}-resume-1", env=_synthetic(harness=bad_h),
                  dispatch_budget_usd=1.0, process={}, store_spent_usd=lambda p: 0.0, reconciliation=signed,
                  trust=trust, load_carry=lambda b: loads.append(b))
    assert not loads


# ================================================================== the real driver refuses before any model dispatch
def _drill(rt, state: Path, ledger_run: str) -> subprocess.CompletedProcess:
    env = _env(rt, {"ASMH_DRILL_STATE": str(state), "ASMH_DEV_KEY_ROOT": str(state / "keys"),
                    "ASMH_DRILL_LEDGER_RUN": ledger_run, "ASMH_DRILL_BUDGET_USD": "2.0", "ASMH_DRILL_SPEND_USD": "0",
                    "ASMH_DRILL_FAIL_BEFORE_MODEL": "0", "ASMH_DRILL_KILL_AFTER_COMMITS": "0",
                    "ASMH_DRILL_IDENTITY": "measured", "ASMH_RUN_ARCHIVE": str(state.parent / "archive"),
                    "GITHUB_RUN_ID": ledger_run})
    return subprocess.run([str(rt.python), "-I", "-m", "pytest", "-q", "-p", "no:cacheprovider",
                           "tests/dev/cp21_trial_drive_drill.py::test_generation"], cwd=rt.checkout, env=env,
                          capture_output=True, text=True, timeout=1500)


def _plane_calls(state: Path) -> list[str]:
    return sorted(p.name for p in state.parent.glob("plane-composed-*"))


@needs_grader
def test_the_real_driver_continues_on_the_exact_tree_and_refuses_an_injected_input_before_any_model(rt, tmp_path):
    """tests/dev/kvm_real_model_trial.py drive_trial, one process per generation in the fixture runtime, with the
    driver's MEASURED identity (cp21_trial_drive_drill, ASMH_DRILL_IDENTITY=measured) and the scripted double (no
    gateway, no network). Generation 0 waits for a person; generation 1 continues on the exact tree; then an untracked
    importable file appears and generation 2 is refused at its identity check: the plane (the only place a model
    route or transport is composed) is never built, the record is unchanged and nothing kept is loaded. A fresh trial
    with the file present never begins."""
    from asmh.evals.reviewers import INDEPENDENT_VERIFIER, REGISTER_FORMAT, _provision_ssh
    root = tmp_path / "runner"
    root.mkdir(mode=0o700)
    entry = _provision_ssh(tmp_path / "reviewer.json", "owner-test-verifier", INDEPENDENT_VERIFIER, now=None,
                           passphrase="")
    (root / "reviewers.json").write_text(json.dumps({"format": REGISTER_FORMAT, "entries": [entry]}))
    state = root / "st"
    base = "rm-cp22-drill"
    r0 = _drill(rt, state, base)
    assert r0.returncode == 0, r0.stdout[-4000:] + r0.stderr[-2000:]
    assert TR.read_record(state)["status"] == TR.SUSPENDED
    r1 = _drill(rt, state, f"{base}-resume-1")
    assert r1.returncode == 0, r1.stdout[-4000:] + r1.stderr[-2000:]
    res = json.loads((root / f"result-{base}-resume-1.json").read_text())
    assert res["report"]["resumed_from"]["recovery"] == TR.ORDERLY_SUSPENSION, res["report"]
    assert _plane_calls(state) == [f"plane-composed-{base}", f"plane-composed-{base}-resume-1"]

    (rt.checkout / INJECTED).write_text("print('injected')\n")
    before = record_bytes(state)
    r2 = _drill(rt, state, f"{base}-resume-2")
    assert r2.returncode != 0
    # refused at the identity comparison (the recorded identity had no unexpected input; this one does) and, were a
    # reconciliation signed for it, at the trust check that follows
    assert "TrialStateError" in r2.stdout and f"{INJECTED}: untracked or ignored input" in r2.stdout, r2.stdout[-4000:]
    assert record_bytes(state) == before and TR.read_record(state)["generation"] == 1
    assert _plane_calls(state) == [f"plane-composed-{base}", f"plane-composed-{base}-resume-1"]

    fresh = root / "fresh"
    r3 = _drill(rt, fresh, "rm-cp22-drill-fresh")
    assert r3.returncode != 0 and "no trustworthy execution identity" in r3.stdout and INJECTED in r3.stdout, \
        r3.stdout[-4000:]
    assert not (fresh / TR.IDENTITY_FILE).exists() and "plane-composed-rm-cp22-drill-fresh" not in _plane_calls(fresh)
    rec = TR.read_record(state)                  # the generations ran on the measured, trustworthy identity
    assert rec["harness"]["execution"] == {"format": EXECUTION_FORMAT, "unexpected": []}, rec["harness"]
    assert rec["runtime"]["interpreter"]["unexpected"] == [] and rec["model_id"] == "scripted-double"


def _collect_paid_module(rt, tmp_path) -> subprocess.CompletedProcess:
    env = _env(rt, {"ASMH_LEDGER_RUN": "rm-cp22-gate", "ASMH_RUN_STATE_ROOT": str(tmp_path / "rs"),
                    "ASMH_MODEL_KEY_FILE": str(tmp_path / "no-key"), "ASMH_MODEL_BUDGET_USD": "0.5"})
    return subprocess.run([str(rt.python), "-I", "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider",
                           "tests/dev/kvm_real_model_trial.py"], cwd=rt.checkout, env=env, capture_output=True,
                          text=True, timeout=600)


def test_the_paid_module_refuses_at_import_before_it_takes_the_trial_or_reads_any_key(rt, tmp_path):
    """The paid workflow runs `pytest tests/dev/kvm_real_model_trial.py` with ASMH_LEDGER_RUN set: the module's first
    act is the identity check, before the trial's lock, its owner check, its keys, any fixture or the model route.
    An injected input makes the collection fail and nothing is made in the runner's state root."""
    (rt.checkout / INJECTED).write_text("X = 1\n")
    r = _collect_paid_module(rt, tmp_path)
    assert r.returncode != 0, r.stdout[-3000:]
    assert "no trustworthy execution identity" in r.stdout and INJECTED in r.stdout, r.stdout[-3000:]
    assert not (tmp_path / "rs").exists() or not any((tmp_path / "rs").iterdir())
    (rt.checkout / INJECTED).unlink()
    ok = _collect_paid_module(rt, tmp_path / "clean")
    assert ok.returncode == 0, ok.stdout[-3000:] + ok.stderr[-2000:]


def test_the_pi_smoke_refuses_before_it_reads_the_key_or_composes_a_gateway(rt, tmp_path):
    (rt.checkout / INJECTED).write_text("X = 1\n")
    ledger = tmp_path / "model-spend.json"
    ledger.write_text(json.dumps({"entries": []}))
    r = subprocess.run([str(rt.python), "-I", "tools/pi_smoke.py", "--budget-usd", "0.05", "--ledger-file",
                        str(ledger), "--key-file", str(tmp_path / "no-key"), "--ledger-run", "rm-cp22-smoke"],
                       cwd=rt.checkout, env=_env(rt, {"HTTPS_PROXY": "http://127.0.0.1:9"}), capture_output=True,
                       text=True, timeout=600)
    assert r.returncode == 2 and "no trustworthy execution identity" in r.stderr and INJECTED in r.stderr, \
        r.stdout[-2000:] + r.stderr[-2000:]


# ================================================================== the other entry points that bind a candidate
# Cold review 1 C1-03: the candidate is the checkout AND the process that runs it (require_trusted), so these run in
# the fixture runtime's own interpreter, never in this test process (whose sys.path and environment are foreign).
CANDIDATE_OF = textwrap.dedent("""
    import importlib.util, json, sys
    from pathlib import Path
    sys.path.insert(0, str(Path.cwd()))
    try:
        if sys.argv[1] == "production":
            from asmh.evals.production import harness_candidate
            out = {"candidate": harness_candidate(Path.cwd())}
        else:
            spec = importlib.util.spec_from_file_location("qualify_slice_cp22", Path.cwd() / "tools/qualify_slice.py")
            Q = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(Q)
            out = {"candidate": Q.candidate()}
    except BaseException as exc:
        out = {"refused": type(exc).__name__ + ": " + str(exc)}
    print("RESULT " + json.dumps(out))
""")


def _candidate_of(rt, which: str) -> dict:
    r = subprocess.run([str(rt.python), "-I", "-c", CANDIDATE_OF, which], cwd=rt.checkout, env=_env(rt),
                       capture_output=True, text=True, timeout=600)
    lines = [x for x in r.stdout.splitlines() if x.startswith("RESULT ")]
    assert lines, r.stdout[-3000:] + r.stderr[-3000:]
    return json.loads(lines[-1][len("RESULT "):])


def test_the_qualified_harness_candidate_refuses_untracked_and_ignored_inputs(rt):
    head = _git(rt.checkout, "rev-parse", "HEAD").strip()
    assert _candidate_of(rt, "production")["candidate"]["commit"] == head
    (rt.checkout / INJECTED).write_text("X = 1\n")
    bad = _candidate_of(rt, "production")
    assert "candidate" not in bad and bad["refused"].startswith("PolicyDenied") and INJECTED in bad["refused"], bad


def test_the_qualification_producer_binds_only_a_clean_immutable_checkout(rt):
    head = _git(rt.checkout, "rev-parse", "HEAD").strip()
    assert _candidate_of(rt, "qualify")["candidate"] == {"commit": head,
                                                         "tree": _git(rt.checkout, "rev-parse", "HEAD^{tree}").strip()}
    (rt.checkout / "sitecustomize.py").write_text("x = 1\n")
    bad = _candidate_of(rt, "qualify")
    assert "candidate" not in bad and bad["refused"].startswith("SystemExit") and "sitecustomize.py" in bad["refused"], \
        bad


def test_the_usd0_gate_tool_passes_a_clean_checkout_and_refuses_an_injected_input(rt, tmp_path):
    """tools/execution_gate.py, the isolated-mode workflow gate (patch proposed for the protected workflows: it
    runs before anything else of the checkout, with a fresh bytecode cache). Checkpoint 23 CP22-02: the gate starts
    -I -S, so it cannot import pytest to verify pytest-rewritten bytecode that earlier tests of this module wrote
    into the shared runtime venv (refused, fail closed; a runner's venv is fresh): a fresh fixture venv here."""
    python = _make_venv(tmp_path / "gate-venv", rt.checkout)
    cmd = [str(python), "-I", "-S", "-X", f"pycache_prefix={tmp_path / 'pyc'}", "tools/execution_gate.py"]
    ok = subprocess.run(cmd, cwd=rt.checkout, env=_env(rt), capture_output=True, text=True, timeout=600)
    assert ok.returncode == 0, ok.stderr[-3000:]
    shown = json.loads(ok.stdout)
    assert shown["harness"]["execution"]["unexpected"] == [] and shown["interpreter"]["unexpected"] == []
    (rt.checkout / INJECTED).write_text("X = 1\n")
    bad = subprocess.run(cmd, cwd=rt.checkout, env=_env(rt), capture_output=True, text=True, timeout=600)
    assert bad.returncode == 1 and INJECTED in bad.stderr and not bad.stdout, bad.stderr[-3000:]


def test_the_gate_accepts_uvs_venv_inside_the_checkout_and_still_refuses_an_injected_input(rt, tmp_path):
    """The runner's `uv sync` puts the environment at <checkout>/.venv. Its site directories and modules are bound
    by the interpreter's environment digest, so the gate must pass a clean checkout run from there (before this,
    every paid run was refused: "sys.path .../.venv/lib/.../site-packages: not a tracked directory"), while an
    untracked input in the checkout itself is still refused."""
    python = _make_venv(rt.checkout / ".venv", rt.checkout)
    cmd = [str(python), "-I", "-S", "-X", f"pycache_prefix={tmp_path / 'pyc'}", "tools/execution_gate.py"]
    ok = subprocess.run(cmd, cwd=rt.checkout, env=_env(rt), capture_output=True, text=True, timeout=600)
    assert ok.returncode == 0, ok.stderr[-3000:]
    shown = json.loads(ok.stdout)
    assert Path(shown["interpreter"]["prefix"]) == (rt.checkout / ".venv").resolve()
    assert shown["harness"]["execution"]["unexpected"] == [] and shown["interpreter"]["unexpected"] == []
    (rt.checkout / INJECTED).write_text("X = 1\n")
    bad = subprocess.run(cmd, cwd=rt.checkout, env=_env(rt), capture_output=True, text=True, timeout=600)
    assert bad.returncode == 1 and INJECTED in bad.stderr and not bad.stdout, bad.stderr[-3000:]
