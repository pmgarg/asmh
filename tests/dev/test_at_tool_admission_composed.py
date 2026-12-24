"""Checkpoint 24 (S1.5.5, NFR-SE-04; open integration item "no runtime admits its tool definitions by digest at load
(ToolRegistry.admit); C's adapter is the loader"). STALE item: C's PiAdapter (the only runtime adapter that loads
tools) admits every tool it is about to offer a run by the digest of the registered definition behind it
(asmh.adapters.tools.admit_tools -> B's ToolRegistry.admit) in its launch preparation, before any container, socket
or model call (commit 101e5a3). This file proves it on the composed plane (PiTrial bound to the ControlPlane, a
real Pi container in the positive control) for every trust-anchor probe.

Trust anchors: the definitions are asmh.adapters.tools.REGISTERED_DEFINITIONS (the code that implements the
registered tools, from the verified clean checkout: asmh.evals.execution_identity); the pins are B's packaged
registry asmh/security/contracts/tool-registry.json (same checkout, generated from builtin-tools.yaml and checked
against its generator and the policy bundle's tool names by tests/dev/test_identity_tools.py). Who can write them:
only a commit (a consistent forgery of both is a change to the reviewed code, outside what admission can see;
residual: the signed policy bundle carries the registered tool NAMES, not their digests, so the pins are not under
the owner's bundle signature). Probes: ABSENT (entry missing), EMPTY (registry without entries), OLDER COPY (entry
pinned to an earlier definition), ALTERED (the loaded definition changed, the pin unchanged; REVOKED entry),
ALTERNATE PATH (a call naming an unregistered tool at the plane: tests/dev/test_tool_registry_composed.py)."""
from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from asmh.adapters import tools as T
from asmh.core.api import record_digest
from asmh.security.tools import ToolRegistry
from tests.dev.test_integration_flow import to_implementation
from tests.dev.test_pi_composed import BUDGET, pi_image, wait_for  # noqa: F401 (fixture)
from tests.dev.test_runflow import AllowAll
from tests.dev.test_scripted_agent import _trial

ROOT = Path(__file__).resolve().parents[2]


def _packaged_doc() -> dict:
    return json.loads((ROOT / "asmh/security/contracts/tool-registry.json").read_text())


def _older(doc):
    for e in doc["entries"]:
        if e["name"] == "write_file":                    # pinned to the definition's previous version
            old = {**T.REGISTERED_DEFINITIONS["write_file"], "version": "0"}
            e["digest"] = record_digest(old)
    return doc


def _revoked(doc):
    for e in doc["entries"]:
        if e["name"] == "edit_file":
            e["status"] = "REVOKED"
    return doc


PROBES = {
    "absent": lambda d: {**d, "entries": [e for e in d["entries"] if e["name"] != "search"]},
    "empty": lambda d: {**d, "entries": []},
    "older_copy": _older,
    "revoked": _revoked,
}


def _launch(t, p):
    _rid, impl = to_implementation(p, budget=BUDGET)
    p.tick()
    run = p.proj("task", impl).data["current_run_id"]
    t.launcher.launch(run)
    p.cp.dispatcher.drain()
    return run


@pytest.mark.parametrize("probe", [*PROBES, "altered_definition"])
def test_at_nfr_se_04_a_run_offered_an_unadmitted_tool_never_starts(tmp_path, pi_image, monkeypatch, probe):  # noqa: F811
    """Proves AT-NFR-SE-04 on the composed runtime path: a run whose offered tools include one that the registry does
    not list (ABSENT, EMPTY), pins to another definition (OLDER COPY), has revoked, or whose loaded definition was
    altered under an unchanged pin, is refused at load: the run never starts, no container runs, no model call is
    made, nothing is admitted for it."""
    gen = _trial(tmp_path, lambda store: AllowAll())
    t, p, agent, _merges = next(gen)
    try:
        if probe == "altered_definition":
            altered = copy.deepcopy(T.REGISTERED_DEFINITIONS)
            altered["shell"]["input_schema"]["properties"]["network"]["enum"] = ["none", "host"]
            monkeypatch.setattr(T, "REGISTERED_DEFINITIONS", altered)
            t.adapter.tool_registry = ToolRegistry.packaged()
        else:
            doc = PROBES[probe](_packaged_doc())
            t.adapter.tool_registry = ToolRegistry.from_records(doc["entries"], doc["version"])
        run = _launch(t, p)
        assert p.state("execution_run", run) != "RUNNING" and not t.live() and not agent.requests  # AT-NFR-SE-04: NEGATIVE unadmitted-tool-run-never-starts
        assert run not in t.adapter.tool_admissions
    finally:
        next(gen, None)


def test_at_nfr_se_04_the_packaged_registry_admits_exactly_the_offered_definitions_at_load(tmp_path, pi_image):  # noqa: F811
    """Positive control on the same composed path: with B's packaged registry (the default the adapter loads) the run
    starts and the adapter recorded, before the start, each offered tool's registered definition digest."""
    gen = _trial(tmp_path, lambda store: AllowAll())
    t, p, agent, _merges = next(gen)
    try:
        assert t.adapter.tool_registry is None                      # nothing injected: the packaged registry
        run = _launch(t, p)
        assert run in t.adapter.tool_admissions
        assert t.adapter.tool_admissions[run] == {n: T.definition_digest(n) for names in T.REGISTERED_AS.values()  # AT-NFR-SE-04: POSITIVE registered-definitions-admitted-at-load
                                                   for n in names}
        assert all(ToolRegistry.packaged().admit(n, d) for n, d in t.adapter.tool_admissions[run].items())
        assert wait_for(lambda: p.state("execution_run", run) in ("RUNNING", "COMPLETED", "FAILED"), timeout=60)  # AT-NFR-SE-04: POSITIVE admitted-run-starts
    finally:
        next(gen, None)
