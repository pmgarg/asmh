"""SW4-09 (FR-CP-13, SR-00): the running proposal path refuses every field that only the control plane derives, and the
schema an agent is given does not offer one. Before, only tests called the rule and the stage check saw 7 of 25 fields.

Trusts: the K5 schemas of the package (`x-asmh-derived`). Untrusted: the proposal."""
from __future__ import annotations

import pytest

from asmh.adapters.proposal_tool import body_schema
from asmh.adapters.stages import derived_field_findings
from asmh.core.authority import ANY_ITEM, ANY_KEY, body_schema_key, derived_fields
from asmh.sched import proposals as P
from asmh.sched.admission import proposal_kinds

FIELDS = [(kind, f) for kind in sorted(proposal_kinds()) for f in derived_fields(body_schema_key(kind))]


def _put(path, value):
    for seg in reversed(path):
        value = [value] if seg == ANY_ITEM else {("k" if seg == ANY_KEY else seg): value}
    return value


@pytest.mark.parametrize("kind,field", FIELDS, ids=[f"{k}{f.pointer}" for k, f in FIELDS])
def test_every_derived_field_is_seen_by_the_stage_check_and_the_pipeline(kind, field):
    body = _put(field.path, "AGENT_SAYS_SO")
    assert any("SR-00" in f for f in derived_field_findings(body_schema_key(kind), body))
    pipe = object.__new__(P.ProposalPipeline)
    pipe._envelope = type("AnyShape", (), {"iter_errors": staticmethod(lambda env: [])})()
    ctx, errors = pipe._admit(None, {"kind": kind, "body": body})
    assert ctx is None and all(e.startswith("SR-00: agent set") for e in errors), errors
    for value in field.agent_may_set or ():
        assert derived_field_findings(body_schema_key(kind), _put(field.path, value)) == []


@pytest.mark.parametrize("kind", sorted({k for k, _ in FIELDS}))
def test_the_schema_given_to_an_agent_offers_no_field_it_may_not_set(kind):
    def derived(node):
        if isinstance(node, dict):
            for name, s in (node.get("properties") or {}).items():
                if isinstance(s, dict) and (s.get("x-asmh-derived") or {"agent_may_set": 1}).get("agent_may_set") is None:
                    assert name not in (node.get("required") or ()), "required and forbidden at once"
                    yield name
            for v in node.values():
                yield from derived(v)
        elif isinstance(node, list):
            for v in node:
                yield from derived(v)
    assert list(derived(body_schema(kind))) == []
    never = [f for k, f in FIELDS if k == kind and f.agent_may_set is None]
    assert bool(list(derived(body_schema(kind, frozen=True)))) == bool(never)     # the frozen copy still has them


def test_a_body_without_derived_fields_passes_the_rule():
    pipe = object.__new__(P.ProposalPipeline)
    pipe._envelope = type("AnyShape", (), {"iter_errors": staticmethod(lambda env: [])})()
    run = type("R", (), {"revoked": True})()
    assert pipe._admit(run, {"kind": "design_compilation.submit", "body": {"compilation": {"data_flows": [
        {"event": "e", "producer": "a", "consumer": "b"}]}}}) == (None, ["run is not live: its authority is revoked"])
