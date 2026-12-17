"""Composed (A + C + D): C's in-run CR-0020 set-aside (asmh.adapters.sdk.set_aside_launch, used by the shim and the
run endpoint) is exactly what workstream A's ProposalPipeline._admit sets aside before its frozen envelope check, and
with D's real overlay a valid startup-setting compilation / launched test passes C's message check while an invalid
one is refused there with D's reason. Run 37: the frozen check in the sandbox refused `configuration` (NOT_SENT)."""
import copy
import json
from pathlib import Path

import pytest

from asmh.adapters import proposal_tool as PT
from asmh.adapters import sdk
from asmh.core.api import new_id
from asmh.sched.proposals import ProposalPipeline
from asmh.verify.api import schema_errors

ROOT = Path(__file__).resolve().parents[2]


def example(kind):
    return json.loads((ROOT / f"asmh/schemas/examples/artifacts/{kind}/valid-min.json").read_text())


def compilation(name="PORT", settings=("PORT",)):
    c = example("design-compilation")
    crit = c["test_obligations"][0]["criteria"][0]
    c["configuration"] = [{"name": name, "channel": "ENV", "type": "integer", "default": "8080", "criteria": [crit],
                           "sensitive": False}]
    c["test_obligations"][0]["launch_settings"] = list(settings)
    c["test_obligations"].append(dict(copy.deepcopy(c["test_obligations"][0]), id="TO-2"))
    del c["test_obligations"][1]["launch_settings"]
    return c


def launched(settings=None):
    return dict(example("protected-test"), mode="BLACK_BOX", launch={"settings": settings or {"PORT": "18081"}})


def message(kind, body):
    rid = new_id("run")
    return {"proposal_id": new_id("prp"), "run_id": rid, "lease_id": "lse-1", "fencing_token": 1,
            "idempotency_key": f"{rid}:{new_id('evt')}", "task_id": new_id("tsk"), "kind": kind,
            "target": {"entity": "design_compilation"}, "body": body}


CASES = [("design_compilation.submit", {"compilation": compilation()}),
         ("design_compilation.submit", {"compilation": example("design-compilation")}),
         ("design_compilation.submit", {"compilation": dict(compilation(), extra=1)}),
         ("protected_test.submit", {"test": launched()}),
         ("protected_test.submit", {"test": example("protected-test")}),
         ("protected_test.submit", {"test": dict(launched(), disk={"scope": "working_directory", "start": "empty",
                                                                   "created": [], "changed": [], "removed": []})}),
         ("task_graph.update", {"x": 1})]


@pytest.mark.parametrize("kind,body", CASES)
def test_c_sets_aside_exactly_what_a_admit_sets_aside(kind, body):
    seen = []

    class Recorder:
        def iter_errors(self, env):
            seen.append(env)
            return iter(())
    pipe = ProposalPipeline.__new__(ProposalPipeline)
    pipe._envelope = Recorder()
    m = message(kind, body)
    pipe._admit(type("R", (), {"revoked": True})(), m)     # stops right after the envelope check
    (env,) = seen
    if kind == "task_graph.update":
        return
    assert env["body"] == sdk.set_aside_launch(kind, body)[0]


def test_with_d_overlay_valid_fields_pass_and_invalid_ones_are_refused_in_c_check():
    schema = next(o.request for o in sdk.K1_OPERATIONS if o.endpoint == "proposals")
    assert sdk.proposal_message_issues(schema, message("design_compilation.submit", {"compilation": compilation()})) == []
    assert sdk.proposal_message_issues(schema, message("protected_test.submit", {"test": launched()})) == []
    bad = sdk.proposal_message_issues(schema, message("design_compilation.submit",
                                                      {"compilation": compilation(name="port")}))
    assert bad and all(i["keyword"] == "cr-0020" for i in bad), bad
    assert [i["message"] for i in bad] == [f"schema: {e} (CR-0020 overlay)" for e in
                                          schema_errors("design-compilation", compilation(name="port"))]
    bad = sdk.proposal_message_issues(schema, message("protected_test.submit", {"test": launched({"port": "1"})}))
    assert bad and all(i["keyword"] == "cr-0020" for i in bad), bad


def test_the_agent_visible_body_schemas_carry_d_overlay_and_accept_what_it_accepts():
    from jsonschema import Draft202012Validator
    PT._body_schema.cache_clear()
    dc, pt = PT.body_schema("design_compilation.submit"), PT.body_schema("protected_test.submit")
    assert "configuration" in dc["$defs"]["artifacts_design_compilation"]["properties"]
    assert "launch" in pt["$defs"]["artifacts_protected_test"]["properties"]
    assert not list(Draft202012Validator(dc).iter_errors({"compilation": compilation()}))
    assert list(Draft202012Validator(dc).iter_errors({"compilation": compilation(name="port")}))
    assert not list(Draft202012Validator(pt).iter_errors({"test": launched()}))
