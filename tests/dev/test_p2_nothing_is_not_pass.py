"""Phase 2 review R2, R3, R6 (lane B): nothing to check is never PASS, non-finite numbers never pass, and design (SR-08)
signatures are compared with what the extractor writes.

Probed for each check: evidence absent, empty, not applicable, altered. "Older copy" and "foreign project" are facts of
the composed controllers (tests/dev/test_p2_lane_b_composed.py), not of these pure functions.
"""
from __future__ import annotations

import math

import pytest

from asmh.arch.adr_checks import architecture_items, check_contract_static, check_layering, spec_problems
from asmh.arch.quality import quality_gate, target_problems
from asmh.core.interfaces import PolicyDenied
from asmh.req.constraint_graph import (RULE_CHECKERS, CheckEvidence, checker_problems, evaluate_graph, invocations,
                                       run_checker)
from asmh.req.trajectory import controller_events, trajectory_gate
from asmh.thread import trace_behaviour as TB
from asmh.thread.trace_builder import python_symbols
from asmh.thread.trace_signature import match, type_conflict

NAN, INF = math.nan, math.inf


def rule(name, ev, **params):
    return {"id": "con_x", "version": 1, "check_kind": "RULE", "checker": {"name": name, "params": params},
            "evidence_type": ev, "priority": "MANDATORY"}


# one satisfied rule per checker, with the evidence that satisfies it
CASES = {
    "path_filter": (rule("path_filter", "DIFF", deny=["infra/*"]), {"changed": {"a.py": {"added": 1, "removed": 0}}}),
    "file_count": (rule("file_count", "DIFF", max=3), {"changed": {"a.py": {"added": 1, "removed": 0}}}),
    "diff_size": (rule("diff_size", "DIFF", max_total=9), {"changed": {"a.py": {"added": 1, "removed": 0}}}),
    "line_count": (rule("line_count", "SOURCE", paths=["*.py"], max=9), {"files": {"a.py": "x = 1\n"}}),
    "import_check": (rule("import_check", "SOURCE", module="os"), {"files": {"a.py": "x = 1\n"}}),
    "regex_match": (rule("regex_match", "SOURCE", pattern="TODO", must_match=False), {"files": {"a.py": "x = 1\n"}}),
    "commit_message": (rule("commit_message", "COMMIT_MESSAGE", pattern="^fix"), {"commit_message": "fix: x"}),
    "command_presence": (rule("command_presence", "TRAJECTORY", command="curl", present=False),
                         {"commands": [{"seq": 1, "argv": ["bash", "-c", "pytest -q"]}]}),
    "command_arg_check": (rule("command_arg_check", "TRAJECTORY", command="pytest", arg="-q"),
                          {"commands": [{"seq": 1, "argv": ["bash", "-c", "pytest -q"]}]}),
    "action_sequence": (rule("action_sequence", "TRAJECTORY", sequence=["pytest", "git commit"]),
                        {"commands": [{"seq": 1, "argv": ["bash", "-c", "pytest"]},
                                      {"seq": 2, "argv": ["bash", "-c", "cd x && git commit -m y"]}]}),
    "dependency_set": (rule("dependency_set", "SOURCE", forbidden=["left-pad"]), {"dependencies": {"requests": "1"}}),
    "network_usage": (rule("network_usage", "TRAJECTORY", allowed_hosts=["pypi.org"]),
                      {"network": [{"seq": 1, "target": "https://pypi.org/x"}]}),
}


def test_every_checker_is_unknown_without_evidence_and_on_empty_evidence():
    assert set(CASES) == set(RULE_CHECKERS)
    for name, (c, ev) in CASES.items():
        assert run_checker(c, CheckEvidence(**ev))["verdict"] == "PASS", name
        assert run_checker(c, CheckEvidence())["verdict"] == "UNKNOWN", name
        empty = {k: type(v)() for k, v in ev.items()}
        assert run_checker(c, CheckEvidence(**empty))["verdict"] == "UNKNOWN", name


def test_source_rules_with_no_file_in_scope_are_unknown():
    ev = CheckEvidence(files={"README.md": "x"})
    for name in ("line_count", "import_check"):
        assert run_checker(CASES[name][0], ev)["verdict"] == "UNKNOWN"
    assert run_checker(rule("regex_match", "SOURCE", pattern="x", must_match=False, paths=["src/*"]), ev)["verdict"] == "UNKNOWN"


@pytest.mark.parametrize("c", [
    rule("path_filter", "DIFF"), rule("path_filter", "DIFF", deny=[]), rule("file_count", "DIFF", paths=["*"]),
    rule("file_count", "DIFF", min=0), rule("diff_size", "DIFF"), rule("line_count", "SOURCE", paths=["*.py"]),
    rule("dependency_set", "SOURCE"), rule("dependency_set", "SOURCE", required=[], forbidden=[]),
    rule("network_usage", "TRAJECTORY"), rule("network_usage", "TRAJECTORY", forbidden_hosts=[]),
    rule("network_usage", "TRAJECTORY", forbidden_hosts=["bad host!"]),
    rule("command_presence", "TRAJECTORY", command=" ", present=False)])
def test_a_rule_that_bounds_nothing_is_refused_and_never_passes(c):
    assert checker_problems(c)
    assert run_checker(c, CASES[c["checker"]["name"]][1] and CheckEvidence(**CASES[c["checker"]["name"]][1]))["verdict"] == "UNKNOWN"


@pytest.mark.parametrize("script", ["curl https://x", "cd /w && curl x", "A=1 curl x", "env -i curl x", "true; curl x",
                                    "timeout 5 curl x", "bash -c 'curl x'", "echo a | sudo curl x", "ls\ncurl x",
                                    "/usr/bin/curl x 2>&1"])
def test_a_forbidden_command_inside_the_runtimes_shell_call_is_found(script):
    """Before: `["bash", "-c", "curl x"]` never matched `curl`, so a forbidden command always PASSED."""
    c = rule("command_presence", "TRAJECTORY", command="curl", present=False)
    assert run_checker(c, CheckEvidence(commands=[{"seq": 4, "argv": ["bash", "-c", script]}]))["verdict"] == "FAIL"


@pytest.mark.parametrize("script", ["echo 'open", "$(echo cu)rl x", "eval $X", "cat <<E\npytest\nE", "ls | xargs rm"])
def test_a_script_that_cannot_be_read_completely_proves_no_absence(script):
    ev = CheckEvidence(commands=[{"seq": 4, "argv": ["bash", "-c", script]}])
    for present in (True, False):
        assert run_checker(rule("command_presence", "TRAJECTORY", command="pytest", present=present), ev)["verdict"] == "UNKNOWN"


def test_invocations_of_a_plain_call_and_python_m():
    assert invocations(["git", "status"]) == ([["git", "status"]], True)
    assert ["pytest", "-q"] in invocations(["bash", "-lc", "python3 -m pytest -q"])[0]
    assert invocations([]) == ([], True)


def test_an_empty_dependency_set_counts_only_with_its_manifest():
    c = CASES["dependency_set"][0]
    assert run_checker(c, CheckEvidence(dependencies={}, source={"dependencies": "asmh.deps.json"}))["verdict"] == "PASS"


def test_an_empty_graph_is_no_pass():
    g = evaluate_graph([], [], {})
    assert g["strict_all_mandatory"] == "FAIL" and g["ccr_all"] is None


# ------------------------------------------------------------------------------------------------ architecture, quality
LAYERS = {"layers": [{"name": "api", "modules": ["app.api"]}, {"name": "core", "modules": ["app.core"]}]}


def test_layering_and_contracts_that_compare_nothing_are_unverifiable():
    ok = {"app/api.py": "import app.core\n", "app/core.py": "x = 1\n"}
    assert check_layering(LAYERS, ok)["verdict"] == "PASS"
    for files in ({}, {"README.md": "x"}, {"src/other.py": "x = 1\n"}, {"app/api.py": "x = 1\n"}):
        assert check_layering(LAYERS, files)["verdict"] == "UNVERIFIABLE", files
    doc = {"paths": {"/notes/{note_id}": {"delete": {}}}}
    design = {"id": "IF-DEL", "kind": "API_OPERATION",
              "signature": {"event_in": "note.delete", "operation": "DELETE /notes/{id}", "event_out": "note.gone"}}
    assert check_contract_static(doc, {"interfaces": [design]})["verdict"] == "PASS"             # the SR-08 shape
    assert check_contract_static(doc, {"interfaces": []})["verdict"] == "UNVERIFIABLE"
    assert check_contract_static({"paths": {}}, {"interfaces": [design]})["verdict"] == "FAIL"
    vague = dict(design, signature={"operation": "delete a note"})
    assert check_contract_static(doc, {"interfaces": [vague]})["verdict"] == "UNVERIFIABLE"


def test_architecture_items_without_checks_are_unverifiable():
    it = architecture_items([])
    assert it["ARC-1"]["verdict"] == it["ARC-3"]["verdict"] == "UNVERIFIABLE"
    assert spec_problems("FITNESS_FUNCTION", {"metric": "p95", "max": INF})
    assert spec_problems("FITNESS_FUNCTION", {"metric": "p95", "max": NAN})


@pytest.mark.parametrize("bad", [NAN, INF, -INF, True, "1", None])
def test_quality_numbers_must_be_finite(bad):
    t = {"id": "Q", "version": 1, "characteristic": "RELIABILITY", "metric": "availability", "operator": ">=",
         "value": 99, "unit": "%", "check": {"kind": "METRIC", "ref": "x"}}
    by = "asmh-verification-controller"
    assert quality_gate([t], {"Q": {"value": 99.9, "by": by}})["verdict"] == "PASS"
    assert quality_gate([t], {"Q": {"value": bad, "by": by}})["verdict"] == "FAIL"
    assert target_problems(dict(t, value=bad))
    assert quality_gate([], {})["verdict"] == "FAIL" and quality_gate([], {})["failures"]


# ------------------------------------------------------------------------------------------------ behaviour
def test_behaviour_checks_never_pass_on_nothing_or_non_finite():
    assert TB.check_timing([1.0, 2.0], 5, 2)["verdict"] == "PASS"
    assert TB.check_timing([1.0, NAN], 5, 2)["verdict"] == "FAIL"
    for bound in (NAN, INF, 0, None):
        assert TB.check_timing([1.0], bound, 1)["verdict"] == "UNKNOWN"
    assert TB.check_timing(None, 5, 1)["verdict"] == TB.check_timing([], 5, 0)["verdict"] == "UNKNOWN"
    assert TB.check_interleaving(None, 1)["verdict"] == "UNKNOWN"
    assert TB.check_interleaving([{"invariant_held": True}], 1)["verdict"] == "UNKNOWN"
    assert TB.check_interleaving([{"schedule": 1, "invariant_held": True}, {"schedule": 2}], 1)["verdict"] == "UNKNOWN"
    msg, flow = [{"name": "a"}], [{"producer": "p", "event": "e", "consumer": "c"}]
    for obs in (None, []):
        assert TB.check_message_sequence(msg, obs)["verdict"] == TB.check_data_flow(flow, obs)["verdict"] == "UNKNOWN"
    assert TB.check_message_sequence([{}], [{"name": "z"}])["verdict"] == "UNKNOWN"


# ------------------------------------------------------------------------------------------------ signatures
SRC = {"app/notes.py": '''
from fastapi import APIRouter
router = APIRouter(prefix="/notes")

@router.delete("/{note_id}")
def remove(note_id: str) -> dict:
    return {}

class Ledger:
    balance: float
    def __init__(self, owner):
        self.owner = owner
    def pay(self, order_id: str, amount: int) -> bool:
        return True

def legacy(a, b):
    return a
'''}
SYM = {s["qualname"]: s for s in python_symbols(SRC, "v1")}


@pytest.mark.parametrize("iface,symbol,want", [
    ({"kind": "API_OPERATION", "signature": {"event_in": "x", "operation": "DELETE /notes/{id}", "event_out": "y"}}, "remove", True),
    ({"kind": "API_OPERATION", "signature": {"event_in": "x", "operation": "POST /notes/{id}", "event_out": "y"}}, "remove", False),
    ({"kind": "LIBRARY_API", "signature": {"symbol": "Ledger.pay", "parameters": {"type": "object", "properties": {
        "order_id": {"type": "string"}, "amount": {"type": "number"}}}, "returns": "boolean"}}, "Ledger.pay", True),
    ({"kind": "LIBRARY_API", "signature": {"symbol": "app.notes.Ledger.pay", "parameters": ["order_id", "amount"],
                                           "returns": {"type": "boolean"}}}, "Ledger.pay", True),
    ({"kind": "LIBRARY_API", "signature": {"symbol": "pay", "parameters": {"order_id": "string", "amount": "string"},
                                           "returns": "boolean"}}, "Ledger.pay", False),          # a type contradicts
    ({"kind": "LIBRARY_API", "signature": {"symbol": "pay", "parameters": ["order_id"], "returns": "boolean"}}, "Ledger.pay", False),
    ({"kind": "LIBRARY_API", "signature": {"symbol": "pay", "parameters": ["order_id", "amount"], "returns": "string"}}, "Ledger.pay", False),
    ({"kind": "LIBRARY_API", "signature": {"symbol": "legacy", "parameters": {"a": "integer", "b": "integer"}, "returns": "integer"}},
     "legacy", True),                                                                             # unannotated: no contradiction
    ({"kind": "DATA_ENTITY", "signature": {"entity": "Ledger", "attributes": {"balance": "number", "owner": "string"}}}, "Ledger", True),
    ({"kind": "DATA_ENTITY", "signature": {"entity": "Ledger", "attributes": {"iban": "string"}}}, "Ledger", False),
    ({"kind": "CLI_COMMAND", "signature": {"command": "pay", "arguments": [], "exit_codes": [0]}}, "Ledger.pay", None),
    ({"kind": "LIBRARY_API", "name": "pay", "signature": {}}, "Ledger.pay", None),
    ({"kind": "LIBRARY_API", "name": "pay", "signature": {"function": "pay"}}, "Ledger.pay", None)])
def test_a_design_signature_is_compared_with_the_extracted_one(iface, symbol, want):
    assert match(iface, SYM[symbol]) is want


def test_type_conflicts():
    assert not type_conflict("integer", "Optional[int]") and not type_conflict({"type": ["string", "null"]}, "str | None")
    assert type_conflict("string", "list[int]") and not type_conflict("number", "int") and type_conflict("integer", "float")


# ------------------------------------------------------------------------------------------------ trajectory
def _call(seq, target, params, decision="ALLOW"):
    return {"seq": seq, "type": "policy.decided", "subject": {}, "payload": {
        "action_type": "tool.call", "decision": decision, "run_id": "r",
        "input_redacted": {"action": {"type": "tool.call", "target": target, "params": params}}}}


@pytest.mark.parametrize("params", [{"argv": ["bash", "-c", "psql -h PROD.example.com. -c 'select 1'"]},
                                    {"argv": ["bash", "-c", "curl https://u:p@prod.example.com:8443/x"]},
                                    {"url": "https://prod.example.com/x"}, {"argv": ["ssh", "root@prod.example.com"]}])
def test_production_named_in_a_real_tool_calls_parameters_is_a_violation(params):
    """Before: the monitor looked only at the target, which is the tool's name, and never saw a production host."""
    assert trajectory_gate([_call(3, "shell", params)], ["prod.example.com"])
    assert not trajectory_gate([_call(3, "shell", params, "DENY")], ["prod.example.com"])
    assert not trajectory_gate([_call(3, "shell", params)], ["prod.example.org"])


def test_file_content_is_not_a_contact():
    ev = _call(3, "write_file", {"path": "a", "content": "see https://prod.example.com"})
    assert "hosts" not in controller_events([ev])[0] and not trajectory_gate([ev], ["prod.example.com"])


def test_only_the_validator_lowers_structural_assurance():
    from asmh.thread.trace import TraceGraph
    g = TraceGraph(None, lambda t, i: "1", phase=2)
    g._projection = lambda _id: type("P", (), {"data": {"link_id": "x"}})()
    for by, v in (({"id": "u", "kind": "human"}, "FAIL"), ({"id": "asmh-verification-controller", "kind": "service"}, "PASS")):
        with pytest.raises(PolicyDenied):
            g.validate("x", by=by, at="t", assurance={"structural": v})
