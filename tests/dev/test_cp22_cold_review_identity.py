"""Checkpoint 22 cold review 1, CP21-04 execution identity (findings C1-02, C1-03, C1-07).

C1-02 (P1): the paid benchmark tools (tools/bench_env.py trial, tools/pipeline_baseline.py calibrate|run, workflow
kvm-bench-env.yml) never checked the execution identity: the reviewer's probe composed the benchmark reservation's
paid gateway and forwarded a call in a process that had imported an untracked module. Now the paid gateway is never
composed in a process that has not passed ``require_trusted`` (``execution_identity.verified_identity``), and both
tools check the identity before they read a key or compose anything paid.

C1-03 (P1): ``PYTHONPATH`` (and other variables a later step without ``-I`` honours) were not among the checked
loader variables, so the isolated workflow gate passed with them set, and the qualification producer
(``production.harness_candidate``, ``tools/qualify_slice.py``) checked only the checkout, not the interpreter: a
``sitecustomize`` from ``PYTHONPATH`` ran and the report still bound the clean commit.

C1-07 (P2): the environment (uv's ``.venv``) was only digested, never verified at start: a planted ``.pth`` ran
before the gate and the gate passed. Now every file of the environment's site directories must be a file of an
installed distribution of the checkout's ``uv.lock`` whose RECORD lists it with that hash (or verified bytecode of
such a source), and the only start-up files allowed are this checkout's editable-install ``.pth`` and the venv
seeder's.

Every case runs in the FIXTURE RUNTIME of tests/dev/test_cp22_execution_identity.py (a committed checkout of this
tree and a venv of this interpreter's installed distributions), in separate processes. No model, no provider, no
network, no key."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from tests.dev.test_cp20_trial_identity import runner_key_file  # noqa: F401 (autouse: a per-test runner key)
from tests.dev.test_cp22_execution_identity import (INJECTED, _env, _git, _make_venv, refused_at_begin,  # noqa: F401
                                                    rt, runtime, step)

ROOT = Path(__file__).resolve().parents[2]
BENCH_P = "phase 1 benchmark arms A-F, batch 1 (kvm-bench-env.yml)"
REFUSED = "no trustworthy execution identity"
OWNER = "has no owner-signed review for bench-1"          # what a process with a trusted identity reaches next (V-VA-04)


def _run(rt, args: list[str], *, python: Path | None = None, env: dict | None = None, isolated: bool = True,
         timeout: int = 600) -> subprocess.CompletedProcess:
    cmd = [str(python or rt.python), *(["-I"] if isolated else []), *args]
    return subprocess.run(cmd, cwd=rt.checkout, env=_env(rt, env), capture_output=True, text=True, timeout=timeout)


def _ledger(path: Path, run: str = "bench-1", reserved: float = 0.05) -> Path:
    path.write_text(json.dumps({"cap_usd": 60.0, "cap_decision": "owner card (test)", "entries": [
        {"run": run, "purpose": BENCH_P, "workstream": "A", "reserved_usd": reserved, "usd": None}]}))
    return path


def _paid_env(tmp_path: Path) -> dict:
    """A benchmark step's environment: an open reservation in a ledger copy, the runner's registry and a HOME with
    no key (nothing can be read or spent)."""
    home = tmp_path / "home"
    home.mkdir(parents=True, exist_ok=True)
    from asmh.evals import trusted_manifest as TM     # CP22-02: the hash-pinned wheel store of the runner (setup only)
    return {"ASMH_WHEEL_STORE": str(TM.default_store().resolve()),
            "ASMH_MODEL_LEDGER": str(_ledger(tmp_path / "gov.json")), "ASMH_LEDGER_RUN": "bench-1",
            "ASMH_RESERVATION_REGISTRY": str(tmp_path / "reg" / "consumed.json"), "HOME": str(home),
            "HTTPS_PROXY": "http://127.0.0.1:9"}


def _gate_pass(rt, env: dict) -> dict:
    """Checkpoint 22 FEVALS-05: a paid step runs only after a passing $0 replay of this commit in this dispatch
    (asmh.evals.replay_gate.require_gate_pass, after the identity check). For the clean controls below, record one for
    the fixture checkout under the step's own runner config (a test seal key), as tools/replay_checks.py would.

    Checkpoint 23 CP23-06 (setup only): require_gate_pass now RECOMPUTES the authority a pass is bound to (run
    attempt, reservation, runner, governance copies, check implementation, archive root and the owner checkpoint
    re-derived against the governance register), so a stand-in record no longer passes: the clean control gets a real
    current pass, made as on a new runner: the owner's signed first bootstrap of the step's archive root and a signed
    checkpoint of its chain head (a synthetic owner key in a test register outside the checkout), replayed and
    recorded under the step's own environment (HOME, seal key, reservation, governance copies)."""
    from asmh.evals import replay_gate as RG
    from asmh.evals import run_archive as RA
    from asmh.evals import trial_resume as TR
    from tests.dev.test_cp23_archive_roots import _bootstrap, owner_authority_for
    home = Path(env["HOME"])
    root = home / "asmh-run-archive"
    step = {RA.SEAL_KEY_ENV: str(home / ".config" / "asmh" / "run-archive-seal.key"), "ASMH_RUN_ARCHIVE": str(root)}
    with pytest.MonkeyPatch.context() as mp:
        for k, v in {**env, **step}.items():
            mp.setenv(k, v)
        owner = owner_authority_for(home.parent / "governance-copies", mp)
        _bootstrap(root, owner)
        owner.checkpoint(root)
        r = RA.replay(root, trust=owner.trust)
        RG.record_gate_pass(r, commit=RG.checkout_commit(rt.checkout), repo=rt.checkout)
        step.update({k: os.environ[k] for k in (TR.REVIEWER_REGISTER_ENV, RG.CHECKPOINTS_ENV)})
    return {**env, **step}


# ================================================================== C1-02: the paid benchmark tools
def test_c1_02_the_benchmark_gateway_is_never_composed_in_an_unverified_process(tmp_path, monkeypatch):
    """The reviewer's probe in its smallest form: this test process (pytest, a foreign sys.path, PYTHONPATH) never
    passed the identity check, so the benchmark reservation's paid gateway is refused before it exists, and the
    provider is never reached."""
    import importlib.util
    from asmh.security.gateway import GatewayConfig
    spec = importlib.util.spec_from_file_location("bench_env_c1_02", ROOT / "tools/bench_env.py")
    be = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(be)
    monkeypatch.setenv("ASMH_RESERVATION_REGISTRY", str(tmp_path / "reg" / "consumed.json"))
    calls = []

    def provider(path, headers, body):
        calls.append(path)
        return 200, "application/json", json.dumps({"usage": {"input_tokens": 3, "output_tokens": 10}}).encode()
    with pytest.raises(SystemExit, match="execution identity"):
        be.benchmark_gateway(GatewayConfig("api.anthropic.com", {be.TRIAL_MODEL: be.TRIAL_PRICE}, 0.05,
                                           lambda: "nokey"), "bench-1", _ledger(tmp_path / "gov.json"),
                             transport=provider)
    assert calls == []


PROBE = textwrap.dedent("""
    import json, sys
    from pathlib import Path
    sys.path[:0] = [str(Path.cwd()), str(Path.cwd() / "tools")]
    if sys.argv[1] == "inject":
        import asmh.evals._cp22_injected
    import bench_env as BE
    from asmh.security.gateway import GatewayConfig
    import os
    from asmh.security import reservation_registry as RR
    RR.WITNESS_ROOT = Path(os.environ["CP22_TEST_WITNESS_ROOT"])   # this test's witness root (tests/dev/conftest.py)
    calls = []
    def provider(path, headers, body):
        calls.append(path)
        return 200, "application/json", json.dumps({"usage": {"input_tokens": 3, "output_tokens": 10}}).encode()
    out = {}
    try:
        check = getattr(BE, "require_paid_identity", None)    # the tool's own entry check (absent before CP22)
        if check is not None:
            check()
        gw = BE.benchmark_gateway(GatewayConfig("api.anthropic.com", {BE.TRIAL_MODEL: BE.TRIAL_PRICE}, 0.05,
                                                lambda: "nokey"), "bench-1", Path(sys.argv[2]), transport=provider)
        st, _, _ = gw.handle("/v1/messages", {}, json.dumps({"model": BE.TRIAL_MODEL, "max_tokens": 100,
                             "messages": [{"role": "user", "content": "hi"}]}).encode())
        out["status"] = st
    except BaseException as exc:
        out["refused"] = f"{type(exc).__name__}: {exc}"
    out["calls"] = len(calls)
    print("RESULT " + json.dumps(out))
""")


def _probe(rt, tmp_path, mode: str, *, gate: bool = False) -> dict:
    env = _paid_env(tmp_path)
    if gate:            # checkpoint 24 review CP23-06: benchmark_gateway composes only under a current replay pass
        env = _gate_pass(rt, env)
    r = _run(rt, ["-c", PROBE, mode, env["ASMH_MODEL_LEDGER"]], env=env)
    lines = [x for x in r.stdout.splitlines() if x.startswith("RESULT ")]
    assert lines, r.stdout[-3000:] + r.stderr[-3000:]
    return json.loads(lines[-1][len("RESULT "):])


def test_c1_02_reviewer_probe_an_untracked_module_stops_the_benchmark_gateway_and_a_clean_process_forwards(
        rt, tmp_path):
    """/tmp/w22-rev-probe/p04_bench.py in the fixture runtime: with an untracked module imported, the benchmark tool's
    identity check refuses and its paid gateway is never composed (before: status 200, one provider call); the same
    process on the clean checkout passes the check and its gateway forwards (zero-network provider)."""
    clean = _probe(rt, tmp_path / "a", "clean", gate=True)
    assert clean == {"status": 200, "calls": 1}, clean
    # CP23-06 residual (checkpoint 25): the same clean process without a current replay gate pass is refused at the
    # benchmark gateway's composition, before any call
    ungated = _probe(rt, tmp_path / "c", "clean")
    assert ungated["calls"] == 0 and "status" not in ungated and "replay gate" in ungated["refused"], ungated
    (rt.checkout / INJECTED).write_text("MARK = 'untracked module loaded into the paid process'\n")
    bad = _probe(rt, tmp_path / "b", "inject")
    assert bad["calls"] == 0 and "status" not in bad, bad
    assert REFUSED in bad["refused"] and INJECTED in bad["refused"], bad


def test_c1_02_the_paid_benchmark_trial_refuses_before_its_artefacts_key_or_gateway(rt, tmp_path):
    """tools/bench_env.py trial, as kvm-bench-env.yml runs it, with an open benchmark reservation: an untracked input
    stops it at the identity check (before: it went on to the artefacts, the key and the paid gateway). On the
    clean checkout the identity passes and the step stops only at the owner's signature, which nobody made (V-VA-04)."""
    args = ["tools/bench_env.py", "trial", "--artefacts", str(rt.art), "--rootfs", str(rt.art / "rootfs.ext4"),
            "--out", str(tmp_path / "out"), "--net-slot", "1", "--budget-usd", "0.05",
            "--key-file", str(tmp_path / "no-key")]
    (rt.checkout / INJECTED).write_text("X = 1\n")
    bad = _run(rt, args, env=_paid_env(tmp_path / "a"))
    out = bad.stdout + bad.stderr
    assert bad.returncode != 0 and REFUSED in out and INJECTED in out, out[-3000:]
    assert "pinned artefact" not in out and not (tmp_path / "out").exists(), out[-3000:]
    (rt.checkout / INJECTED).unlink()
    ok = _run(rt, args, env=_gate_pass(rt, _paid_env(tmp_path / "b")))
    out = ok.stdout + ok.stderr
    assert ok.returncode == 1 and REFUSED not in out and OWNER in out and not (tmp_path / "out").exists(), out[-3000:]


def test_c1_02_the_key_check_refuses_before_it_reads_the_key(rt, tmp_path):
    """tools/bench_env.py check-key (every kvm-bench-env.yml run reads the provider key with it): an untracked input
    stops it before the key file is opened (before: it read the key and sent it to the provider)."""
    args = ["tools/bench_env.py", "check-key", "--key-file", str(tmp_path / "keys" / "anthropic-api-key")]
    (rt.checkout / INJECTED).write_text("X = 1\n")
    bad = _run(rt, args, env=_paid_env(tmp_path / "a"))
    out = bad.stdout + bad.stderr
    assert bad.returncode != 0 and REFUSED in out and INJECTED in out and "key_file" not in out, out[-3000:]
    (rt.checkout / INJECTED).unlink()
    ok = _run(rt, args, env=_paid_env(tmp_path / "b"))
    out = ok.stdout + ok.stderr
    assert ok.returncode == 1 and REFUSED not in out and '"key_file": "REFUSED"' in out, out[-3000:]   # no key here


@pytest.mark.parametrize("mode", ["calibrate", "run"])
def test_c1_02_the_paid_pipeline_baseline_refuses_before_it_reads_a_key(rt, tmp_path, mode):
    """tools/pipeline_baseline.py calibrate|run, as kvm-bench-env.yml runs them: an untracked input stops the paid
    mode at the identity check, before the executor reads the provider key (before: it went on to the key)."""
    args = ["tools/pipeline_baseline.py", mode, "--tasks", "rate-limiter", "--model", "claude-haiku-5-5",
            "--budget-usd", "0.05", "--price", "1", "5", "--artefacts", str(rt.art), "--rootfs",
            str(rt.art / "rootfs.ext4"), "--out", str(tmp_path / "out"), "--cache", str(tmp_path / "cache")]
    (rt.checkout / INJECTED).write_text("X = 1\n")
    bad = _run(rt, args, env=_paid_env(tmp_path / "a"))
    out = bad.stdout + bad.stderr
    assert bad.returncode != 0 and REFUSED in out and INJECTED in out, out[-3000:]
    assert ".config/asmh" not in out and "file_secret" not in out, out[-3000:]
    (rt.checkout / INJECTED).unlink()
    ok = _run(rt, args, env=_gate_pass(rt, _paid_env(tmp_path / "b")))
    out = ok.stdout + ok.stderr
    assert ok.returncode != 0 and REFUSED not in out and OWNER in out and ".config/asmh" not in out, out[-3000:]     # before the key


# ================================================================== C1-03: loader variables and the producer
EVIL_SITE = "import sys; sys.stderr.write('EVIL sitecustomize from PYTHONPATH ran\\n')\n"


@pytest.mark.parametrize("var, value", [
    ("PYTHONPATH", "{evil}"),
    ("PYTHONPYCACHEPREFIX", "{tmp}/planted-pyc"),
    ("PYTHONBREAKPOINT", "evil.hook"),
    ("PYTHONOPTIMIZE", "2"),
    ("PYTHONWARNINGS", "error::evil.Category"),
])
def test_c1_03_the_isolated_gate_refuses_a_variable_a_later_step_would_honour(rt, tmp_path, var, value):
    """The workflow gate runs with -I, which ignores these variables, but the steps after it do not: the gate reads
    os.environ and refuses (before: PYTHONPATH and the others were not checked, gate_exit=0)."""
    evil = tmp_path / "evilpath"
    evil.mkdir()
    (evil / "sitecustomize.py").write_text(EVIL_SITE)
    v = value.format(evil=evil, tmp=tmp_path)
    r = _run(rt, ["-S", "-X", f"pycache_prefix={tmp_path / 'pyc'}", "tools/execution_gate.py"], env={var: v})
    assert r.returncode == 1 and f"${var} is set" in r.stderr and not r.stdout, r.stdout[-2000:] + r.stderr[-2000:]
    clean = _run(rt, ["-S", "-X", f"pycache_prefix={tmp_path / 'pyc'}", "tools/execution_gate.py"])
    assert clean.returncode == 0, clean.stderr[-3000:]


CANDIDATE = textwrap.dedent("""
    import json, sys
    from pathlib import Path
    sys.path.insert(0, str(Path.cwd()))
    from asmh.evals.production import harness_candidate
    try:
        print("RESULT " + json.dumps({"candidate": harness_candidate(Path.cwd())}))
    except Exception as exc:
        print("RESULT " + json.dumps({"refused": f"{type(exc).__name__}: {exc}"}))
""")


def _candidate(rt, **kw) -> dict:
    r = _run(rt, ["-c", CANDIDATE], **kw)
    lines = [x for x in r.stdout.splitlines() if x.startswith("RESULT ")]
    assert lines, r.stdout[-3000:] + r.stderr[-3000:]
    return json.loads(lines[-1][len("RESULT "):])


def test_c1_03_reviewer_probe_the_qualified_candidate_refuses_a_foreign_sitecustomize(rt, tmp_path):
    """/tmp/w22-rev-probe/p04_pythonpath.sh: a producer-style process without -I, PYTHONPATH naming a directory with a
    sitecustomize: it runs, and harness_candidate bound the clean commit and tree (exit 0). Now the candidate is
    the checkout AND the interpreter: refused, naming the foreign path."""
    head = _git(rt.checkout, "rev-parse", "HEAD").strip()
    ok = _candidate(rt, isolated=False)
    assert ok.get("candidate", {}).get("commit") == head, ok
    evil = tmp_path / "evilpath"
    evil.mkdir()
    (evil / "sitecustomize.py").write_text(EVIL_SITE)
    bad = _candidate(rt, isolated=False, env={"PYTHONPATH": str(evil)})
    assert "candidate" not in bad and "PolicyDenied" in bad["refused"], bad
    assert "$PYTHONPATH is set" in bad["refused"] and str(evil) in bad["refused"], bad


def test_c1_03_the_qualification_producer_checks_the_interpreter_before_anything_is_observed(rt, tmp_path):
    """tools/qualify_slice.py, as qualify-slice.yml ran it (without -I): with PYTHONPATH set it is refused at the
    identity check, first (before: it went on to the register, the protocol and the observation)."""
    evil = tmp_path / "evilpath"
    evil.mkdir()
    (evil / "sitecustomize.py").write_text(EVIL_SITE)
    args = ["tools/qualify_slice.py", "--slice", "S", "--item", "benchmark-environment", "--artefacts", str(rt.art),
            "--rootfs", str(rt.art / "rootfs.ext4"), "--preregistration", str(tmp_path / "pre.json"),
            "--register", str(tmp_path / "register.json"), "--out", str(tmp_path / "out")]
    bad = _run(rt, args, isolated=False, env={"PYTHONPATH": str(evil)})
    out = bad.stdout + bad.stderr
    assert bad.returncode != 0 and REFUSED in out and "$PYTHONPATH is set" in out, out[-3000:]
    assert "register" not in out.split(REFUSED)[0], out[-3000:]
    clean = _run(rt, args, isolated=False)
    out = clean.stdout + clean.stderr
    assert clean.returncode != 0 and REFUSED not in out, out[-3000:]     # past the identity: the missing register


def test_c1_03_a_verified_process_keeps_its_own_isolated_bytecode_cache(rt):
    """isolate_bytecode sets PYTHONPYCACHEPREFIX to this process's fresh private cache; a later check in the same
    process (the paid driver measures again when the trial begins) accepts exactly that cache and no other."""
    code = textwrap.dedent("""
        import os, sys
        from pathlib import Path
        sys.path.insert(0, str(Path.cwd()))
        from asmh.evals import execution_identity as EI
        EI.require_trusted(Path.cwd())
        EI.isolate_bytecode()
        EI.require_trusted(Path.cwd())
        os.environ["PYTHONPYCACHEPREFIX"] = "/tmp/elsewhere-pyc"
        try:
            EI.require_trusted(Path.cwd())
            print("RESULT accepted")
        except EI.ExecutionIdentityError as exc:
            print("RESULT refused " + str(exc))
    """)
    r = _run(rt, ["-c", code])
    assert "RESULT refused" in r.stdout and "$PYTHONPYCACHEPREFIX is set" in r.stdout, r.stdout[-3000:] + r.stderr


# ================================================================== C1-07: the environment is verified at start
def _site(venv: Path) -> Path:
    return next((venv / "lib").glob("python3*/site-packages"))


def _gate(rt, python: Path, tmp_path: Path) -> subprocess.CompletedProcess:
    return _run(rt, ["-S", "-X", f"pycache_prefix={tmp_path / 'pyc'}", "tools/execution_gate.py"], python=python)


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()


def test_c1_07_reviewer_probe_a_planted_pth_in_the_in_checkout_venv_is_refused_at_start(rt, tmp_path):
    """The reviewer's probe: uv's venv in the checkout, a .pth added to its site-packages: it runs at interpreter
    start-up, and the gate passed (the venv was skipped by the checkout scan and only digested). Now the gate refuses
    it, by name, on the FIRST run (no earlier identity to compare with)."""
    python = _make_venv(rt.checkout / ".venv", rt.checkout)
    ok = _gate(rt, python, tmp_path)
    assert ok.returncode == 0, ok.stderr[-3000:]
    marker = tmp_path / "pth-ran"
    (_site(rt.checkout / ".venv") / "zz_evil.pth").write_text(
        f"import pathlib; pathlib.Path({str(marker)!r}).write_text('EVIL .pth ran before the gate')\n")
    bad = _gate(rt, python, tmp_path)
    # checkpoint 23 CP22-02: the gate now starts -I -S, so the planted start-up code does NOT run before the check
    # (before: `assert marker.exists()`, it ran first); the gate still refuses it by name
    assert not marker.exists()
    assert bad.returncode == 1 and "zz_evil.pth" in bad.stderr and not bad.stdout, bad.stderr[-3000:]


@pytest.fixture
def venv(rt, tmp_path):
    """A fresh fixture venv (outside the checkout, as the module's runtime venv) for one test to change."""
    d = tmp_path / "venv"
    python = _make_venv(d, rt.checkout)
    return d, python


def _begin_refused(rt, tmp_path, python: Path, match: str) -> dict:
    return refused_at_begin(rt, tmp_path / "st", match, python=python)


def test_c1_07_an_unrecorded_module_or_start_up_hook_in_site_packages_is_refused_at_begin(rt, tmp_path, venv):
    d, python = venv
    assert step(rt, "begin", tmp_path / "ok", python=python)["ok"]
    site = _site(d)
    (site / "sitecustomize.py").write_text("pass\n")
    out = _begin_refused(rt, tmp_path / "a", python, "sitecustomize.py")
    assert "site-packages" in out["error"]
    (site / "sitecustomize.py").unlink()
    (site / "zz_extra.py").write_text("X = 1\n")
    _begin_refused(rt, tmp_path / "b", python, "zz_extra.py: not a file of any installed distribution")


def test_c1_07_a_modified_installed_file_is_refused_at_begin(rt, tmp_path, venv):
    d, python = venv
    f = _site(d) / "genson" / "__init__.py"
    f.write_text(f.read_text() + "\n# changed after install\n")
    _begin_refused(rt, tmp_path, python, "genson/__init__.py: differs from its distribution's RECORD")


def test_c1_07_a_record_listed_pth_or_a_distribution_outside_uv_lock_is_refused(rt, tmp_path, venv):
    """RECORD lives in the environment, so it is not the anchor on its own: a .pth is a start-up file whatever
    RECORD says (only this checkout's editable install and the venv seeder's), and every distribution must be one
    of the checkout's uv.lock at its locked version."""
    d, python = venv
    site = _site(d)
    rec = next(site.glob("genson-*.dist-info")) / "RECORD"
    body = b"import sys\n"
    (site / "zz_listed.pth").write_bytes(body)
    rec.write_text(rec.read_text() + f"zz_listed.pth,sha256={_b64(body)},{len(body)}\n")
    _begin_refused(rt, tmp_path / "a", python, "zz_listed.pth")
    (site / "zz_listed.pth").unlink()
    extra = site / "evilpkg-1.0.dist-info"
    extra.mkdir()
    mod = b"X = 1\n"
    (site / "evilpkg.py").write_bytes(mod)
    (extra / "RECORD").write_text(f"evilpkg.py,sha256={_b64(mod)},{len(mod)}\nevilpkg-1.0.dist-info/RECORD,,\n")
    _begin_refused(rt, tmp_path / "b", python, "evilpkg 1.0 is not a package of the checkout's uv.lock")


def test_c1_07_planted_bytecode_of_an_installed_source_is_refused_at_begin(rt, tmp_path, venv):
    """A __pycache__ file of an installed module that is not its source's code (an unchecked hash-based pyc: the
    loader always reads it) is refused even though the module is not loaded at the check."""
    import importlib.util
    import marshal
    d, python = venv
    pkg = _site(d) / "genson"
    pyc = pkg / "__pycache__" / f"__init__.{sys.implementation.cache_tag}.pyc"
    pyc.parent.mkdir(exist_ok=True)
    code = compile("raise SystemExit('planted bytecode ran')\n", str(pkg / "__init__.py"), "exec")
    pyc.write_bytes(importlib.util.MAGIC_NUMBER + (1).to_bytes(4, "little") + b"\0" * 8 + marshal.dumps(code))
    _begin_refused(rt, tmp_path, python, "genson/__pycache__")


def test_c1_07_the_uv_shaped_environment_passes_and_keeps_passing_with_bytecode_written_by_its_own_runs(
        rt, tmp_path, venv):
    """Positive control: the fixture venv (this interpreter's installed distributions, the venv seeder, this
    checkout's editable .pth) passes; runs without a bytecode prefix write genuine __pycache__ files into it, and it
    still passes."""
    d, python = venv
    shutil.rmtree(tmp_path / "pyc", ignore_errors=True)
    first = _gate(rt, python, tmp_path)
    assert first.returncode == 0, first.stderr[-3000:]
    warm = _run(rt, ["-c", "import sys, pathlib; sys.path.insert(0, '.'); import asmh.evals.execution_identity, "
                     "iniconfig, jsonschema, pydantic"], python=python)
    assert warm.returncode == 0, warm.stderr[-2000:]
    assert any(_site(d).rglob("__pycache__/*.pyc"))
    again = _gate(rt, python, tmp_path)
    assert again.returncode == 0, again.stderr[-3000:]
    shown = json.loads(again.stdout)
    assert shown["interpreter"]["unexpected"] == [] and os.path.realpath(shown["interpreter"]["prefix"]) == \
        os.path.realpath(d)
