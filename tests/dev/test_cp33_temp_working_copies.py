"""Plane working copies are deleted (NFR-PR-01/03; phase 2 paid run 51758007523, 2026-12-25).

The paid run's data protection did not hold: 57 plaintext ``asmh-*`` working copies in the protected temporary root,
left by about fifteen plane components that created them with tempfile.mkdtemp and never removed them (the dispatch's
replay gate and scale preflight, earlier dispatches). asmh.core.workdirs makes them with their owner process (pid and
start time) in the name and removes them when that process exits; the data-protection check reports every asmh-*
entry no running process owns; the paid trial driver deletes those before the check and reports how many.

Probes: a process's working directories are gone after it exits; one killed before its exit handlers stays and is a
leftover, as are unmarked entries and a reused pid (other start time); a running process's directory is not; the
composed check reports leftovers and not the plane's live directories; the sweep deletes only leftovers; the plane
components no longer create unmarked directories."""
from __future__ import annotations

import ast
import os
import subprocess
import sys
from pathlib import Path

import pytest

from asmh.core.api import workdirs
from tests.dev.test_cp23_project_encryption import world  # noqa: F401
from tests.dev.conftest import *  # noqa: F401,F403

ROOT = Path(__file__).resolve().parents[2]
PROBE = lambda path, **kw: {"encrypted": True}                    # noqa: E731


def _child(tmp: Path, code: str) -> str:
    out = subprocess.run([sys.executable, "-c", "import sys; sys.path.insert(0, sys.argv[1]);"
                          "from asmh.core.api import workdirs;" + code, str(ROOT), str(tmp)],
                         capture_output=True, text=True, check=True, timeout=60)
    return out.stdout.strip()


def test_a_process_working_directories_are_removed_when_it_exits(tmp_path):
    made = _child(tmp_path, "d = workdirs.make('pi-runs', dir=sys.argv[2]); (d / 'f').write_text('x'); print(d)")
    assert Path(made).name.startswith("asmh-pi-runs-p") and not Path(made).exists()
    assert workdirs.leftovers(tmp_path) == []


def test_a_killed_process_leaves_a_leftover_and_the_sweep_deletes_only_leftovers(tmp_path):
    dead = Path(_child(tmp_path, "import os; d = workdirs.make('bundles', dir=sys.argv[2]); print(d, flush=True); "
                                 "os._exit(0)"))
    assert dead.is_dir()                                            # no exit handler ran
    (tmp_path / "asmh-merge-tree-old").mkdir()                       # unmarked: written before the helper
    pid = os.getpid()
    reused = tmp_path / f"asmh-vout-p{pid:x}s1-abc"                    # this pid, another start time
    reused.mkdir()
    live = workdirs.make("stores", dir=tmp_path)
    other = tmp_path / "pytest-of-someone"
    other.mkdir()
    assert workdirs.leftovers(tmp_path) == sorted([dead.name, "asmh-merge-tree-old", reused.name])
    assert workdirs.owned(live) and live.name not in workdirs.leftovers(tmp_path)
    assert sorted(workdirs.sweep(tmp_path)) == sorted([dead.name, "asmh-merge-tree-old", reused.name])
    assert live.is_dir() and other.is_dir() and workdirs.leftovers(tmp_path) == []
    workdirs.release(live)
    assert not live.exists()


def test_a_short_directory_names_its_owner_inside_and_its_sockets_fit_the_protected_temporary_root(tmp_path):
    """The VMs' root: MicrovmRuntime refuses one whose socket paths pass 107 bytes, which the owner's name in the paid runner's
    protected temporary root would cause (phase 2, before its second paid run)."""
    from asmh.security.agent_vm import MAX_UNIX_PATH, name_for
    vms = workdirs.make("vms", dir=tmp_path, short=True)
    worst = len(f"/srv/asmh/data/tmp/{vms.name}/{name_for('run_' + '0' * 26)}-xxxxxxxx/v.sock_65535")
    assert worst <= MAX_UNIX_PATH < worst + len("p3f0a1cs1234567-")       # a six-digit pid, a few days of uptime
    assert workdirs.leftovers(tmp_path) == []
    dead = Path(_child(tmp_path, "import os; print(workdirs.make('vms', dir=sys.argv[2], short=True), flush=True); os._exit(0)"))
    assert workdirs.leftovers(tmp_path) == [dead.name] == workdirs.sweep(tmp_path) and vms.is_dir()
    workdirs.release(vms)


def test_a_directory_held_for_a_block_is_owned_meanwhile_and_gone_after(tmp_path):
    with pytest.raises(ValueError):
        with workdirs.held("pkg", tmp_path) as d:
            assert d.is_dir() and workdirs.leftovers(tmp_path) == []
            raise ValueError
    assert not d.exists()


def test_the_composed_check_reports_leftovers_and_not_the_planes_live_directories(world):
    w = world
    tmp = w.tmp / "tmp"
    tmp.mkdir(exist_ok=True)
    assert w.p.cp.data_protection_problems(encryption_status=PROBE) == []
    live = workdirs.make("pi-outputs", dir=tmp)                     # the running plane's own working directory
    assert w.p.cp.data_protection_problems(encryption_status=PROBE) == []
    left = tmp / "asmh-bundles-0jpidbr9"                             # the paid run's first leftover, unmarked
    left.mkdir()
    probs = w.p.cp.data_protection_problems(encryption_status=PROBE)
    assert len(probs) == 1 and probs[0].startswith("temporary files (") and "1 plaintext plane working copies left" \
        in probs[0] and "asmh-bundles-0jpidbr9" in probs[0], probs
    workdirs.sweep(tmp)
    assert w.p.cp.data_protection_problems(encryption_status=PROBE) == [] and live.is_dir()
    workdirs.release(live)


def test_the_plane_components_create_no_unmarked_working_directory():
    """Every tempfile directory with an asmh- prefix in the plane's production code is gone, TemporaryDirectory included: it
    removes itself, but a data-protection check that runs meanwhile would read it as a leftover."""
    bad = []
    for f in sorted((ROOT / "asmh").rglob("*.py")):
        if f.name == "workdirs.py":
            continue
        for n in ast.walk(ast.parse(f.read_text("utf-8"))):
            if isinstance(n, ast.Call) and ast.unparse(n.func).endswith(("mkdtemp", "TemporaryDirectory")):
                pre = next((k.value for k in n.keywords if k.arg == "prefix"), None)
                text = ast.unparse(pre).lstrip("f").strip("'\"") if pre is not None else ""
                # a prefix that carries its owner process (pid and start time) is marked: execution_identity's own,
                # which stays standard-library only (see the last test)
                if text.startswith("asmh-") and not ("-p{os.getpid():x}s{" in text):
                    bad.append(f"{f.relative_to(ROOT)}:{n.lineno}")
    assert bad == [], bad


def test_the_paid_driver_deletes_leftovers_before_the_check_and_reports_them():
    tree = ast.parse((ROOT / "tests/dev/kvm_real_model_trial.py").read_text("utf-8"))
    fn = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "_data_protection")
    body = ast.unparse(fn)
    assert body.index("workdirs.sweep(") < body.index("compose_data_protection(")
    assert "report['temp_leftovers_deleted']" in body and "DATA_PROTECTION_ENV" in body


def test_the_execution_gate_s_bytecode_cache_is_a_marked_working_directory_of_its_process(tmp_path):
    """asmh.evals.execution_identity stays standard-library only (the $0 gate imports it under -I -S): its own bytecode
    cache carries the same owner marking, so the check knows it as live while the process runs, and it is removed at
    the process's exit."""
    made = subprocess.run([sys.executable, "-c", "import sys, os, tempfile; sys.path.insert(0, sys.argv[1]);"
                           "tempfile.tempdir = sys.argv[2];"
                           "from asmh.evals import execution_identity as E; from asmh.core import workdirs;"
                           "d = E._owned_tempdir('pyc'); print(d); print(workdirs.leftovers(sys.argv[2]))",
                           str(ROOT), str(tmp_path)], capture_output=True, text=True, check=True, timeout=60).stdout.split("\n")
    assert Path(made[0]).name.startswith("asmh-pyc-p") and made[1] == "[]"
    assert not Path(made[0]).exists() and workdirs.leftovers(tmp_path) == []


def test_every_sandbox_probe_passes_its_sandbox_only_strings(tmp_path):
    """KVM eval-trial 51778613783 (d8fa5fa1): the secret-isolation probe handed its held working directory (a Path, where
    tempfile.TemporaryDirectory gave a str) into the argv of the microVM runtime, whose spec is JSON: TypeError. Every
    probe's argv reaches the sandbox as strings."""
    import json as _json
    from asmh.adapters import conformance as C

    class Target:
        def __init__(self):
            self.argvs = []

        def python(self):
            return "python3"

        def host_address(self):
            return "127.0.0.1"

        def exec(self, argv, *, workspace, workspace_mode, timeout_s):
            _json.dumps(list(argv))                           # what the microVM runtime does with it
            assert all(isinstance(a, str) for a in argv), [type(a) for a in argv]
            self.argvs.append(list(argv))
            return 0, _json.dumps({"found": [], "escaped": [], "written": []})

    t = Target()
    for probe in (C.probe_secret_isolation, C.probe_fs_confinement):
        probe(t, tmp_path)
    assert len(t.argvs) >= 2


def test_every_module_that_uses_workdirs_imports_it_and_no_embedded_program_does():
    """kvm-verify-executor 51792928879 (7108dc3e): the import was inserted inside microvm_selftest's in-guest PROBE program
    (a string), so the module itself never bound `workdirs` (NameError) and the guest program would import asmh. Every
    asmh module that calls workdirs binds it at import, and no string constant in asmh/ carries the import."""
    import ast
    bad = []
    for f in sorted((ROOT / "asmh").rglob("*.py")):
        src = f.read_text(encoding="utf-8")
        if "workdirs." not in src or f.name == "workdirs.py":
            continue
        tree = ast.parse(src)
        bound = {a.asname or a.name.split(".")[-1] for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom))
                 for a in n.names}
        uses = any(isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id == "workdirs"
                   for n in ast.walk(tree))
        if uses and "workdirs" not in bound:
            bad.append(f"{f.relative_to(ROOT)}: uses workdirs without importing it")
        bad += [f"{f.relative_to(ROOT)}: an embedded program imports workdirs" for n in ast.walk(tree)
                if isinstance(n, ast.Constant) and isinstance(n.value, str) and "import workdirs" in n.value]
    assert not bad, bad
