"""FR-RT-12 (owner decision 2026-12-24, CR-0049): a phase 1 builder run offers its model at most six tools: view,
search, edit, write, shell and propose. The body schema of a proposal kind is a request of `propose` itself
(`schema_only: true`); a proposal refused for its body's schema carries that schema, so the agent can correct it.

The Pi runtime, the ASMH Pi extension, the shim (its K5 check), the harness tools and the B2 endpoints are real; only
the model is scripted, and the sink answers a marked body as the pipeline's schema check would (as VerdictSink does
for a semantic refusal in tests/dev/test_pi_adapter.py)."""
import json

import pytest
from jsonschema import Draft202012Validator

from asmh.adapters import proposal_tool as PT
from asmh.adapters.pi import adapter as pi_adapter
from asmh.adapters.sdk import LaunchRefused
from asmh.adapters.tools import TOOLS
from tests.dev.test_pi_adapter import Env, VerdictSink, pi_image  # noqa: F401

SIX = ["view", "search", "edit", "write", "shell", "propose"]


def test_a_builder_run_with_proposal_kinds_is_offered_exactly_the_six_tools():
    """AT-FR-RT-12: the default tool manifest of a builder run that may propose has six tools (CR-0049)."""
    assert PT.TOOL_NAMES == ("propose",)
    assert PT.proposal_config("builder", "IMPLEMENTATION")["proposal_kinds"]         # a builder may propose
    assert pi_adapter.run_tools(list(TOOLS), True) == SIX  # AT-FR-RT-12: POSITIVE builder-run-offers-at-most-six-tools
    assert pi_adapter.run_tools(list(TOOLS), False) == SIX[:5]
    assert pi_adapter.MAX_RUN_TOOLS == 6


def test_a_run_offering_more_than_six_tools_is_refused_at_launch(monkeypatch):
    """AT-FR-RT-12: fail closed: a seventh tool (the former `proposal_schema`) refuses the launch instead of reaching the model."""
    monkeypatch.setattr(pi_adapter, "PROPOSAL_TOOLS", ("propose", "proposal_schema"))
    with pytest.raises(LaunchRefused, match="TOOL_LIMIT_EXCEEDED"):  # AT-FR-RT-12: NEGATIVE a-seventh-tool-refuses-the-launch
        pi_adapter.run_tools(list(TOOLS), True)


class SchemaSink(VerdictSink):
    """REJECTED with a `schema:` error (the pipeline's envelope/body schema check) for a marked body."""

    def proposal(self, uow, run, proposal):
        if proposal["body"].get("text") == "schema refuse me":
            self.calls.append(("proposal", run.run_id, proposal["proposal_id"]))
            return {"proposal_id": proposal["proposal_id"], "status": "REJECTED",
                    "errors": [{"path": "body/text", "message": "schema: body/text: overlay refuses this text"}]}
        return super().proposal(uow, run, proposal)


def test_propose_answers_the_schema_and_a_schema_refusal_carries_it_on_the_real_pi_runtime(pi_image, tmp_path):  # noqa: F811
    env = Env(tmp_path, [], sink=SchemaSink())
    rid = env.view.run_id
    good = {"entry_kind": "LESSON", "text": "calc.add was inverted", "origin_run": rid, "data_class": "PROJECT_MEMORY"}
    env.model.script = [
        {"tools": [{"name": "propose", "input": {"kind": "memory.propose", "schema_only": True}}]},
        {"tools": [{"name": "proposal_schema", "input": {"kind": "memory.propose"}}]},
        {"tools": [{"name": "propose", "input": {"kind": "discovery_report.submit", "schema_only": True}}]},
        {"tools": [{"name": "propose", "input": {"kind": "memory.propose", "body": {**good, "text": 7}}}]},
        {"tools": [{"name": "propose", "input": {"kind": "memory.propose", "body": {**good, "text": "schema refuse me"}}}]},
        {"tools": [{"name": "propose", "input": {"kind": "memory.propose", "body": {**good, "text": "refuse me"}}}]},
        {"tools": [{"name": "propose", "input": {"kind": "memory.propose", "body": good, "rationale": "lesson"}}]},
        {"text": "Recorded the lesson."},
    ]
    try:
        env.seed({"calc.py": "x = 1\n"})
        assert env.start()["status"] == "STARTED"
        logs = env.wait()
        results = env.model.tool_results()
        assert len(results) == 7, (results, logs, env.sink.calls)

        # the composed builder run offers exactly the six tools; proposal_schema is not one of them
        tools = {t["name"]: t for t in env.model.requests[0]["tools"]}
        assert sorted(tools) == sorted(SIX), sorted(tools)
        for t in tools.values():
            Draft202012Validator.check_schema(t["input_schema"])
        props = tools["propose"]["input_schema"]
        assert "schema_only" in props["properties"] and "body" not in props.get("required", []), props
        assert "schema_only" in tools["propose"]["description"]

        # 1. the schema request returns the kind's self-contained body schema, as proposal_schema did
        schema = json.loads(results[0])
        assert schema == PT.body_schema("memory.propose")
        assert schema["required"] == ["entry_kind", "text", "origin_run", "data_class"] and "$defs" in schema
        # 2. proposal_schema is unknown: nothing answers it
        assert "not found" in results[1].lower() or "unknown tool" in results[1].lower(), results[1]
        assert "$defs" not in results[1]
        # 3. a kind not offered to the run has no schema to show
        assert "not offered" in results[2] and "offered: artifact.register" in results[2], results[2]
        # 4. the shim's K5 check refuses a schema-invalid body before sending it; the refusal carries the schema
        refused = json.loads(results[3])
        assert refused["status"] == "NOT_SENT" and any("/body/text" in e for e in refused["errors"]), refused
        assert refused["schema"] == schema
        # 5. the pipeline's schema refusal (REJECTED, `schema:` errors) carries the schema too
        rejected = json.loads(results[4])
        assert rejected["status"] == "REJECTED" and rejected["schema"] == schema, rejected
        # 6. a semantic refusal is answered as before (no schema: it would not help)
        semantic = json.loads(results[5])
        assert semantic["status"] == "REJECTED" and "schema" not in semantic, semantic
        assert "the text says to refuse it" in results[5]
        # 7. a valid proposal is still ACCEPTED, and its ack is the plain K1 ack
        ack = json.loads(results[6])
        assert ack["status"] == "ACCEPTED" and ack["committed"]["entity"] == "artifact" and "schema" not in ack
        sent = [c for c in env.sink.calls if c[0] == "proposal"]
        assert len(sent) == 3, (env.sink.calls, logs)        # the schema requests and the NOT_SENT never left
        assert ("result", rid, "COMPLETED") in env.sink.calls, (env.sink.calls, logs)
    finally:
        env.close()
