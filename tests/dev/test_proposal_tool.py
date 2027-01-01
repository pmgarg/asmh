"""S1.6.2/S1.6.6 proposal tools (A-PRN-1): the kinds a run is offered, the self-contained body schemas the model
sees, and the content-derived envelope identifiers. The Pi end-to-end path is in tests/dev/test_pi_adapter.py and
the composed control-plane path in tests/dev/test_pi_composed.py."""
import json
from pathlib import Path

import pytest
import yaml
from jsonschema import Draft202012Validator, FormatChecker

from asmh.adapters import proposal_tool as P
from asmh.core.interfaces import ValidationError
from asmh.schemas import k5

ROOT = Path(__file__).resolve().parents[2]
EXAMPLES = ROOT / "asmh/schemas/examples/proposals"
CONTRACT = yaml.safe_load((ROOT / "asmh/core/contracts/proposal-kinds.yaml").read_text())["kinds"]


def test_offered_kinds_are_exactly_the_contract_pairs():
    for role in ("planner", "builder", "research", "verifier"):
        for task_kind in ("DISCOVERY", "ELICITATION", "DESIGN", "PLANNING", "RESEARCH", "IMPLEMENTATION", "REPAIR",
                          "VERIFICATION_JOB", "OPERATIONS"):
            want = [k for k, v in CONTRACT.items() if role in v["roles"] and task_kind in v["task_kinds"]]
            assert P.kinds_for(role, task_kind) == want
    assert P.kinds_for("planner", "DISCOVERY") == ["task_graph.update", "requirement.draft",
                                                   "discovery_report.submit", "memory.propose",
                                                   "consultation.request"]
    assert "merge.request" not in P.kinds_for("planner", "DESIGN")
    assert P.kinds_for("verifier", "DISCOVERY") == ["memory.propose"] and P.kinds_for("nobody", "DISCOVERY") == []
    cfg = P.proposal_config("planner", "PLANNING")
    assert cfg["proposal_kinds"] == ["task_graph.update", "memory.propose", "consultation.request"]
    assert set(cfg["proposal_schemas"]) == set(cfg["proposal_kinds"])
    with pytest.raises(ValidationError):
        P.schema_key("deploy.now")


@pytest.mark.parametrize("kind", sorted(CONTRACT))
def test_self_contained_body_schema_judges_every_example_as_k5_does(kind):
    """The schema handed to the model is the K5 schema with every reference copied in: a 2020-12 schema with no
    external reference, and on every K5 example (positive and negative) it gives the same verdict as K5 itself."""
    schema = P.body_schema(kind, frozen=True)
    Draft202012Validator.check_schema(schema)
    text = json.dumps(schema)
    assert '"$id"' not in text
    refs = [n["$ref"] for n in _walk(schema) if isinstance(n, dict) and "$ref" in n]
    assert all(r.startswith("#/$defs/") and r[len("#/$defs/"):] in schema["$defs"] for r in refs), refs
    mine = Draft202012Validator(schema, format_checker=FormatChecker())
    ref = k5().validator(P.schema_key(kind))
    files = sorted((EXAMPLES / P.schema_key(kind)[len("proposals/"):-len(".schema.json")]).glob("*.json"))
    assert files, kind
    verdicts = set()
    for f in files:
        inst = json.loads(f.read_text())
        assert mine.is_valid(inst) == ref.is_valid(inst), f
        verdicts.add(ref.is_valid(inst))
    assert True in verdicts                    # at least one positive example per kind


def _walk(node):
    yield node
    if isinstance(node, dict):
        for v in node.values():
            yield from _walk(v)
    elif isinstance(node, list):
        for v in node:
            yield from _walk(v)


def test_envelope_ids_are_a_function_of_run_and_content():
    run = "run_01ARZ3NDEKTSV4RRFFQ69G5FAV"
    a = P.envelope_ids(run, "memory.propose", {"entity": "memory"}, {"text": "x", "n": 1})
    assert a == P.envelope_ids(run, "memory.propose", {"entity": "memory"}, {"n": 1, "text": "x"})
    assert a != P.envelope_ids(run, "memory.propose", {"entity": "memory"}, {"text": "y", "n": 1})
    assert a != P.envelope_ids(run, "memory.propose", {"entity": "memory"}, {"text": "x", "n": 1}, "why")
    assert a != P.envelope_ids("run_01ARZ3NDEKTSV4RRFFQ69G5FAW", "memory.propose", {"entity": "memory"},
                               {"text": "x", "n": 1})
    pid, key = a
    assert pid.startswith("prp_") and len(pid) == 30 and key.startswith(run + ":prp:") and len(key) >= 8


def test_local_checks_name_the_offered_kinds():
    kinds = P.kinds_for("planner", "DISCOVERY")
    assert P.check_call(kinds, "discovery_report.submit", {"report": {}}, None) == []
    errs = P.check_call(kinds, "merge.request", [], {"id": 1})
    assert len(errs) == 3 and "offered: task_graph.update" in errs[0]
    assert P.default_target("discovery_report.submit") == {"entity": "discovery_report"}


def test_task_graph_update_is_offered_with_the_cr_0013_overlay_and_frozen_bodies_still_judged_alike():
    """The model is shown the body the control plane validates: the CR-0013 overlay (capabilities and SR-24
    candidates), self-contained; every frozen K5 example gets the same verdict from it as from K5 itself, except
    those the overlay deliberately widens (none among the examples)."""
    s = P.body_schema("task_graph.update")
    Draft202012Validator.check_schema(s)
    assert {"capabilities", "planning_cycle"} <= set(s["properties"])
    assert all(r.startswith("#/$defs/") for n in _walk(s) if isinstance(n, dict) and "$ref" in n for r in [n["$ref"]])
    mine, ref = Draft202012Validator(s, format_checker=FormatChecker()), k5().validator(P.schema_key("task_graph.update"))
    for f in sorted((EXAMPLES / "task-graph-update").glob("*.json")):
        inst = json.loads(f.read_text())
        assert mine.is_valid(inst) == ref.is_valid(inst), f


def test_a_typed_digest_for_a_handed_back_file_is_refused_in_run_with_how_to_hand_the_file_back():
    """Run 11: test authors typed a sha256 of a file outside outputs/; the committer then found no such run output.
    The tool refuses before sending, and names outputs/<name> and {{output:<name>}}; only kinds whose committer reads
    run outputs (OUTPUT_FIELDS) are checked."""
    from asmh.adapters.api import OUTPUT_FIELDS, output_field_problems, output_howto
    up = "sha256:" + "a" * 64
    body = {"test": {"body": {"content_digest": "sha256:" + "b" * 64}}}
    (p,) = output_field_problems("protected_test.submit", body, {up})
    assert p.startswith("test.body.content_digest: 'sha256:" + "b" * 64 + "' is not the digest of a file this run")
    assert "`outputs/<name>`" in p and "{{output:<name>}}" in p and "Never compute or type a digest" in p
    assert output_field_problems("protected_test.submit", {"test": {"body": {"content_digest": up}}}, {up}) == []
    assert output_field_problems("protected_test.submit", body, set())       # nothing uploaded: still refused
    assert output_field_problems("adr.draft", body, set()) == [] and output_howto("adr.draft") is None
    (r,) = output_field_problems("research_report.submit", {"report": {"body_digest": "sha256:" + "b" * 64}}, {up})   # S2.7.3
    assert r.startswith("report.body_digest: ") and output_howto("research_report.submit")
    assert output_field_problems("research_report.submit", {"report": {"body_digest": up}}, {up}) == []
    assert set(OUTPUT_FIELDS) == {"protected_test.submit", "research_report.submit"}
