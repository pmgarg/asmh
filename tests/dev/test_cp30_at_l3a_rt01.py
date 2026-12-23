"""Checkpoint 30 evidence lane L3a (review E06): AT-FR-RT-01, the code-path half, on the COMPOSED control plane.

AT-FR-RT-01: "The K1 conformance suite passes for the first adapter; the control plane has no runtime-specific code
paths outside adapters."

The first half (the Pi runtime qualified through the composed plane's own conformance suite) is
tests/dev/test_pi_composed_qualification.py. This test is the second half:

* the runtime-specific code is DERIVED from production, not listed by hand: every concrete K1 adapter class
  (a subclass of asmh.adapters.sdk.AdapterBase), the adapter sub-package it lives in, and every adapter module that
  imports one of those classes (the Pi trial runtime). Its names are every top-level definition of those modules,
  and its runtime names are what each concrete adapter class declares (`"pi"`, the adapter names);
* no production module outside asmh/adapters imports a runtime-specific module, imports a runtime-specific name
  through the adapters facade, or names a runtime by its declared name;
* a K1-only adapter that is neither Pi nor the container adapter (tests/dev/k1_support ProcessAdapter) is negotiated,
  started, heartbeats, delivers its result and is cancelled through the production ControlPlane (RunPlatform of
  tests/dev/test_runflow.py: C's RuntimeCatalogue / RuntimeGuards / adapter manager on the plane's outbox) with no
  change to the plane: the plane reaches runtimes only through the K1 operations."""
from __future__ import annotations

import ast
import importlib
import inspect
import pkgutil
from pathlib import Path

import asmh
import asmh.adapters as adapters_pkg
from asmh.adapters.sdk import AdapterBase
from asmh.adapters.container.adapter import ADAPTER_NAME as CONTAINER_ADAPTER_NAME
from asmh.core.api import Command, InMemoryStateStore
from asmh.sched.composition import ControlPlane
from tests.dev.test_integration_flow import Clock
from tests.dev.test_runflow import SVC, RunPlatform, deliver, heartbeat, post, result, started

ROOT = Path(asmh.__file__).resolve().parent
ADAPTERS = Path(adapters_pkg.__file__).resolve().parent


def _concrete(base):
    for s in base.__subclasses__():
        if s.__module__.startswith("asmh."):
            yield s
        yield from _concrete(s)


def _runtime_specific(base):
    """(runtime module names, their top-level names, declared runtime/adapter names) derived from production."""
    for m in pkgutil.walk_packages(adapters_pkg.__path__, "asmh.adapters."):
        importlib.import_module(m.name)                     # every adapter module, so every subclass is registered
    classes = list(_concrete(base))
    packages = {c.__module__.rsplit(".", 1)[0] for c in classes} - {"asmh.adapters"}
    mods = {m.name for m in pkgutil.walk_packages(adapters_pkg.__path__, "asmh.adapters.")
            if any(m.name == p or m.name.startswith(p + ".") for p in packages)}
    mods |= {c.__module__ for c in classes}
    names = {c.__name__ for c in classes}
    for m in pkgutil.iter_modules(adapters_pkg.__path__, "asmh.adapters."):  # adapter modules built on one runtime
        if m.ispkg or m.name in mods or m.name == "asmh.adapters.api":
            continue
        tree = ast.parse(Path(importlib.import_module(m.name).__file__).read_text())
        if any(isinstance(s, ast.ImportFrom) and s.module in mods and {a.name for a in s.names} & names
               for s in tree.body):
            mods.add(m.name)
    defined = set()
    for mn in mods:
        tree = ast.parse(Path(importlib.import_module(mn).__file__).read_text())
        for s in tree.body:
            if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                defined.add(s.name)
            elif isinstance(s, (ast.Assign, ast.AnnAssign)):
                for t in (s.targets if isinstance(s, ast.Assign) else [s.target]):
                    defined |= {n.id for n in ast.walk(t) if isinstance(n, ast.Name)}
    runtime_names = {CONTAINER_ADAPTER_NAME}
    for c in classes:                                       # the names each concrete adapter declares
        src = inspect.getsource(c)
        for n in ast.walk(ast.parse(src)):
            if isinstance(n, ast.Dict):
                for k, v in zip(n.keys, n.values):
                    if isinstance(k, ast.Constant) and k.value == "name" and isinstance(v, ast.Constant) \
                            and isinstance(v.value, str):
                        runtime_names.add(v.value)
    return mods, {n for n in defined if not n.startswith("_")}, runtime_names


def _findings(files, mods, names, runtime_names):
    out = []
    for f in files:
        tree = ast.parse(Path(f).read_text())
        for n in ast.walk(tree):
            if isinstance(n, ast.Import):
                out += [f"{f}:{n.lineno} imports {a.name}" for a in n.names
                        if any(a.name == m or a.name.startswith(m + ".") for m in mods)]
            elif isinstance(n, ast.ImportFrom) and n.level == 0 and n.module:
                if any(n.module == m or n.module.startswith(m + ".") for m in mods):
                    out.append(f"{f}:{n.lineno} imports from {n.module}")
                elif n.module in ("asmh.adapters", "asmh.adapters.api"):
                    out += [f"{f}:{n.lineno} imports {a.name} (runtime-specific) from {n.module}" for a in n.names
                            if a.name in names or f"asmh.adapters.{a.name}" in mods]
            elif isinstance(n, ast.Compare):            # a branch on a runtime's declared name
                for c in [n.left, *n.comparators]:
                    if isinstance(c, ast.Constant) and c.value in runtime_names:
                        out.append(f"{f}:{n.lineno} compares with the runtime name {c.value!r}")
    return out


def test_at_fr_rt_01_no_runtime_specific_code_path_outside_adapters_and_a_k1_only_adapter_runs_on_the_plane(
        tmp_path):
    """AT-FR-RT-01 (second half): the composed control plane has no runtime-specific code path outside
    asmh/adapters, and a third K1-only adapter runs through the unchanged ControlPlane end to end."""
    clock = Clock()
    p = RunPlatform(InMemoryStateStore(clock=clock.dt), clock)
    try:
        assert isinstance(p.cp, ControlPlane)
        mods, names, runtime_names = _runtime_specific(AdapterBase)
        assert {"PiAdapter", "ContainerAdapter", "PiTrial"} <= names and "pi" in runtime_names
        plane_files = sorted(str(f) for f in ROOT.rglob("*.py") if ADAPTERS not in f.resolve().parents)
        assert inspect.getsourcefile(ControlPlane) in plane_files

        # the scanner finds a planted runtime-specific path outside the adapters (so an empty answer means something)
        planted = tmp_path / "planted.py"
        planted.write_text("from asmh.adapters.pi.adapter import PiAdapter\nfrom asmh.adapters.api import PiTrial\n"
                           "def f(rt):\n    return rt['runtime']['name'] == 'pi'\n")
        got = _findings([planted], mods, names, runtime_names)
        assert len(got) == 3, got  # AT-FR-RT-01: NEGATIVE planted-runtime-specific-path-outside-adapters-is-found

        found = _findings(plane_files, mods, names, runtime_names)
        assert found == [], found  # AT-FR-RT-01: NEGATIVE no-runtime-specific-code-path-outside-adapters

        # the plane drives a K1-only adapter (neither Pi nor the container adapter) through every K1 operation
        assert type(p.adapter).__module__.split(".", 1)[0] == "tests" and isinstance(p.adapter, AdapterBase)
        impl, run, tok = started(p)                         # negotiate + start through the plane's T03 / R01 / R03
        hb = heartbeat(p, run)
        deliver(p, run, impl)
        rep = post(p, run, "result", result(impl), key="res-00000001")
        assert hb.status == 200 and hb.body["status"] == "OK" and rep.body["status"] == "ACCEPTED" and p.state("task", impl) == "VERIFYING" \
            and p.state("execution_run", run) == "COMPLETED"  # AT-FR-RT-01: POSITIVE k1-only-adapter-runs-on-the-unchanged-composed-plane
    finally:
        p.close()


def test_at_fr_rt_01_the_composed_plane_cancels_a_k1_only_adapter_through_k1_cancel():
    """AT-FR-RT-01 (second half): cancel, the K1 operation the plane uses to end a run, reaches the K1-only adapter
    through the plane's own R09 -> runtime.cancel effect, and the run ends CANCELLED with its process gone."""
    clock = Clock()
    p = RunPlatform(InMemoryStateStore(clock=clock.dt), clock)
    try:
        assert isinstance(p.cp, ControlPlane)
        impl, run, tok = started(p)
        assert p.adapter.procs[run].poll() is None  # AT-FR-RT-01: NEGATIVE runtime-not-ended-before-the-planes-cancel
        r = p.proj("execution_run", run)
        p.eng.transition(Command("execution_run", run, "R09", r.version, SVC, f"cancel-{run}", p.prj,
                                 payload={"reason": "owner cancel"}))
        p.cp.dispatcher.drain()
        assert p.state("execution_run", run) == "CANCELLED" and p.adapter.procs[run].poll() is not None  # AT-FR-RT-01: POSITIVE planes-k1-cancel-ends-the-k1-only-adapters-run
    finally:
        p.close()
