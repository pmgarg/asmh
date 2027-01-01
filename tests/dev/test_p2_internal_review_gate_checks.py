"""Internal review of phase 2, area P2C (gate checks): P2C-03 a rule of the wrong shape is told to its author and never raises in the gate.

The gate runs in every round of a project, so what one rule or one file makes a check raise would stop the project for good."""
from __future__ import annotations

import json
import subprocess

import pytest

from asmh.arch.adr_checks import Check, architecture_items, compile_checks, inline_rule, openapi_operations, rule_problems, run_check, spec_problems
from asmh.arch.quality import finite, target_problems
from asmh.core.api import ReadView, ValidationError
from asmh.sched import design_stage as DS
from asmh.sched.phase2_gates import ARCH_SUITE
from asmh.verify.gate_checks import check_result
from asmh.verify.api import ExecutorUnavailable
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_p2_lane_b_composed import flow  # noqa: F401
from tests.dev.test_verify_service import needs_grader

UI = [{"name": "ui", "modules": ["shop"]}]
# the seven of the review's probe, and the other fields a check reads
MALFORMED = [
    ("CONTRACT_TEST", {"openapi": ["docs/openapi.json"]}), ("CONTRACT_TEST", {"openapi": {"path": "docs/openapi.json"}}),
    ("LAYERING", {"root": ["shop"], "layers": UI}), ("LAYERING", {"layers": [{"name": "ui", "modules": [{"prefix": "shop"}]}]}),
    ("LAYERING", {"layers": UI, "independent": [["shop", None]]}), ("LAYERING", {"layers": UI, "forbidden": [{"from": ["shop"], "to": ["db"]}]}),
    ("FITNESS_FUNCTION", {"metric": ["python lines"], "max": 100}), ("LAYERING", {"layers": UI, "forbidden": 3}),
    ("LAYERING", {"layers": UI, "independent": {"a": 1}}), ("LAYERING", {"layers": [{"name": ["ui"], "modules": ["shop"]}]}),
    ("FITNESS_FUNCTION", {"metric": "python lines", "max": 10 ** 400}), ("FITNESS_FUNCTION", {"metric": "x", "max": 1, "command": {"run": "x"}}),
    ("MIGRATION_TEST", {"command": ["sh", "a\0b"]}), ("MIGRATION_TEST", {"command": ["x" * 70_000]}), ("MIGRATION_TEST", {}),
    ("CONTRACT_TEST", {"command": "pytest"}), ("LAYERING", ["layers"])]
WELL = [("CONTRACT_TEST", {"openapi": "docs/openapi.json"}), ("CONTRACT_TEST", {"command": ["pytest"]}), ("MIGRATION_TEST", {"command": ["alembic", "check"]}),
        ("LAYERING", {"root": "src/", "layers": UI, "forbidden": [{"from": "shop", "to": "db"}], "independent": [["shop.a", "shop.b"]]}),
        ("LAYERING", {"layers": UI, "forbidden": None}), ("FITNESS_FUNCTION", {"metric": "python lines", "max": 100, "min": 0.5})]


@pytest.mark.parametrize("kind,spec", MALFORMED)
def test_a_malformed_rule_is_named_and_compiled_into_no_check(kind, spec):
    assert spec_problems(kind, spec)
    ref = "json:" + json.dumps(spec)
    assert rule_problems([{"kind": kind, "ref": ref}])
    checks, gaps = compile_checks([{"id": "ADR-1", "version": 1, "status": "ACCEPTED", "checks": [{"kind": kind, "ref": ref}]}], {ref: spec})
    assert checks == [] and gaps and architecture_items([], gaps)["ARC-1"]["verdict"] == "FAIL"


@pytest.mark.parametrize("kind,spec", WELL)
def test_a_well_formed_rule_has_no_problem(kind, spec):
    assert spec_problems(kind, spec) == [] == rule_problems([{"kind": kind, "ref": "json:" + json.dumps(spec)}, {"kind": kind, "ref": "a/name"}])


@pytest.mark.parametrize("text", ["{", "[1]", '{"max": NaN}', '{"max": 1' + "0" * 400 + "}", '{"metric": "\\ud800"}', '{"a":' * 6000 + "1" + "}" * 6000,
                                  '{"a": "' + "x" * 70_000 + '"}'])
def test_an_inline_rule_no_record_can_hold_is_none(text):
    """The gate signs the digest of its rules, so one that has no digest stopped every round before any check ran."""
    spec, why = inline_rule("json:" + text)
    assert spec is None and why
    assert rule_problems([{"kind": "FITNESS_FUNCTION", "ref": "json:" + text}])


def test_a_document_or_target_of_an_unusual_shape_is_decided_not_raised():
    assert openapi_operations({"paths": {"/x": {200: {}, True: {}, "GET": {}}}}) == {("GET", "/x")}      # YAML keys that are no text
    assert not finite(10 ** 400) and finite(10 ** 20)
    assert any("finite" in x for x in target_problems({"id": "R", "value": 10 ** 400}))


def _check(kind="MIGRATION_TEST", spec=None):
    return Check("ADR-1@1#0:" + kind, {"id": "ADR-1", "version": 1}, kind, 2, spec or {"command": ["x"]}, "sha256:" + "0" * 64)


def test_what_a_check_raises_is_its_unverifiable_and_trouble_of_the_machine_is_no_result():
    def raising(e):
        def runner(*_a):
            raise e
        return runner
    got = check_result(_check(), files={}, runner=raising(TypeError("unhashable type: 'list'")))
    assert got["verdict"] == "UNVERIFIABLE" and "TypeError: unhashable" in got["evidence"][0]
    assert architecture_items([got])["ARC-1"]["verdict"] == "FAIL"                       # recorded, and never a pass
    for e in (ExecutorUnavailable("no image"), OSError("disk full"), subprocess.TimeoutExpired("docker", 1)):
        with pytest.raises(type(e)):                                                     # the same rule can hold a minute later
            check_result(_check(), files={}, runner=raising(e))
    fine = check_result(_check(), files={}, runner=lambda *_a: {"exit_code": 0})
    assert fine == run_check(_check(), files={}, runner=lambda *_a: {"exit_code": 0}) and fine["verdict"] == "PASS"


@needs_grader
def test_an_accepted_adr_with_a_malformed_rule_fails_arc1_once_and_the_round_goes_on(flow, monkeypatch):  # noqa: F811
    """Composed: the author is refused; a record from before the check (or of another writer) is a gap of ARC-1, not an exception a round."""
    f = flow()
    bad = [{"kind": k, "ref": "json:" + json.dumps(s)} for k, s in MALFORMED[:7]] + [{"kind": "FITNESS_FUNCTION", "ref": 'json:{"metric":"x","max":NaN}'}]
    with pytest.raises(ValidationError, match=r"checks\[0\] \(CONTRACT_TEST\): openapi is the path"):
        f.adr(bad)
    monkeypatch.setattr(DS, "adr_rule_problems", lambda _c: [])                          # as before this check
    f.adr(bad)
    monkeypatch.undo()
    assert f.verify()[0]["action"] == "T12"
    f.worker("integration")
    acts = f.worker("phase2")
    assert {"action": "GATE_EVIDENCE", "merge_request": f.mr, "item": "ARC-1", "result": "FAIL"} in acts, acts
    (item,) = f.gate_items("ARC-1")
    assert item["test_suite"]["suite_id"] == ARCH_SUITE and "openapi is the path" in item["result"]["details"]
    with f.p.store.read() as u:                                                          # the product package reads the layers too
        assert f.p.cp.phase2.package.sources(ReadView(u), f.p.prj).boundaries == []
    assert not [a for a in f.worker("phase2") if a["action"] == "GATE_EVIDENCE"]          # judged once
