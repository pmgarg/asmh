"""DEC28-C2 for the native products of phase 2: a field name that only the check knows proves no defect of a command or a library either."""
from __future__ import annotations

from contextlib import nullcontext
from types import SimpleNamespace

import pytest

from asmh.verify import cli_runtime, journeys, testhost_runtime
from asmh.verify.oracles import run_checks
from asmh.verify.phase2_product import native_adapter
from asmh.verify.product_timing import undecided
from asmh.verify.product_validation import run_product

INTERFACES = {"commands": {"total": {"args": ["file"]}}, "library": {"functions": {"total": {}}}}
CLI = {"profile": {"category": "CLI_TOOL", "adapters": ["CLI"]}, "startup": {"command_name": "tool"}, "interfaces": INTERFACES}
LIBRARY = {"profile": {"category": "LIBRARY", "adapters": ["TEST_HOST"]}, "startup": {}, "interfaces": INTERFACES}


@pytest.mark.parametrize("manifest, module, sandbox, channel, op, part", [
    (CLI, cli_runtime, "CliSandbox", "CLI", "cli", "json"), (LIBRARY, testhost_runtime, "TestHostSandbox", "TEST_HOST", "call", "result")])
@pytest.mark.parametrize("names, verdict", [(["total"], "UNVERIFIABLE"), (["total", "grandsum"], "FAIL"), (None, "FAIL")])
def test_a_native_product_is_judged_by_the_approved_names(monkeypatch, manifest, module, sandbox, channel, op, part, names, verdict):
    check = {"id": "C1", "mandatory": True, "channel": channel, "criteria": ["req_a.AC1"], "actions": [{"op": op, "name": "total"}],
             "oracle": {"type": "EXPECTED_OUTPUT", "field": f"{part}.grandSum", "expected": 3}}
    manifest, seen = {**manifest, "checks": [check], "journeys": []}, []
    answer = {"status": "PASS", "exit_code": 0, part: {"total": 3}}
    sb = SimpleNamespace(act=lambda a: answer, artifact={}, log=[], separation=lambda: {})
    monkeypatch.setattr(module, sandbox, lambda *a, **kw: nullcontext(sb))

    def session(m, act, judge=None, lifecycle=None, names=None, timing=None):
        seen.extend(run_checks(act, m, judge, names, timing))
        return {"phases": {}, "journeys": [], "checks": seen}
    monkeypatch.setattr(journeys, "validate", session)
    assert native_adapter(manifest)
    run_product(None, manifest, True, False, services={}, image=None, browser_image=None,
                phase2=SimpleNamespace(extend=lambda obs, act, m: None, timing=lambda candidate, m: undecided()), names=names)
    assert [r["verdict"] for r in seen] == [verdict], seen
