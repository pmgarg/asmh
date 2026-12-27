"""Owner decision 3 of 2026-12-24: protected tests that run an installed command (test host body with ``command`` and ``cli`` actions).

They trust the APPROVED design (kind, binding language, pure and state_effects of the command), the author who saw no candidate, and the
controller's runner. The candidate supplies only the installed file. Probed: a silent or constant command, a run nobody observed, a
command that writes files, a Python command, a served interface, and phase 1."""
from __future__ import annotations

import ast
import copy
import json
from pathlib import Path

import pytest

from asmh.arch import coverage as COV
from asmh.verify import testhost_tests as T
from asmh.verify.api import TEST_HOST_CHECK, cli_only_criteria, obligation_route, is_tested_command
from asmh.verify.manifest import cli_only_errors
from asmh.verify.obligations import command_criteria
from asmh.verify.system import system_scope
from asmh.core.api import InMemoryStateStore
from tests.dev import test_integration_flow as IF

ROOT = Path(__file__).resolve().parents[2]

OK = {"status": "PASS", "exit_code": 0, "stdout": "5\n", "stderr": "", "json": 5, "crash": False, "timed_out": False}
CMD = {"id": "IF-T", "kind": "CLI_COMMAND", "name": "total", "realises": ["R.AC1"], "binding": {"language": "CPP", "encoding": "BINARY"},
       "signature": {"command": "total", "arguments": ["--plain"], "exit_codes": [0, 2]},
       "semantics": {"operation": "total", "pure": True, "state_effects": []}}


def body(**check):
    return json.dumps({"format": T.FORMAT, "command": {"name": "total"}, "checks": [
        {"id": "c", "actions": [{"op": "cli", "args": [], "stdin": "2 3"}],
         "oracle": {"type": "EXPECTED_OUTPUT", "field": "stdout", "expected": "5\n"}, **check}]}).encode()


@pytest.mark.parametrize("bad", [
    {"actions": []}, {"actions": [{"op": "call", "fn": "x", "args": []}]}, {"actions": [{"op": "cli", "command": "sh"}]},
    {"actions": [{"op": "cli", "args": "x"}]}, {"actions": [{"op": "cli", "stdin": 1}]}, {"actions": [{"op": "cli", "timeout_ms": 0}]},
    {"exit_code": True}, {"exit_code": 137}, {"limits": {"latency_ms": 5}},
    {"oracle": {"type": "EXPECTED_OUTPUT", "field": "status", "expected": "PASS"}},
    {"oracle": {"type": "EXPECTED_OUTPUT", "field": "exit_code", "expected": 2}, "exit_code": 2}])
def test_a_malformed_command_test_is_refused(bad):
    assert T.parse(body())[1] == [] and T.parse(body(**bad))[0] is None
    d = json.loads(body())
    for name in ("../sh", "/bin/sh", "a b", "", None):
        assert T.parse(json.dumps({**d, "command": {"name": name}}).encode())[0] is None, name
    assert T.parse(json.dumps({**d, "library": {}}).encode())[0] is None


@pytest.mark.parametrize("seen, outcome", [
    (OK, "PASS"), ({**OK, "stdout": "6\n"}, "FAIL"), ({**OK, "exit_code": 1}, "FAIL"), ({**OK, "crash": True, "exit_code": -1}, "FAIL"),
    ({**OK, "timed_out": True}, "FAIL"), ({}, "UNVERIFIABLE"), ({"status": "UNKNOWN", "error": "no observation"}, "UNVERIFIABLE"),
    ({k: v for k, v in OK.items() if k != "stdout"}, "UNVERIFIABLE")])
def test_only_an_observed_and_right_run_passes(seen, outcome):
    assert T.judge(T.parse(body())[0], lambda a: seen)[0] == outcome


def test_a_test_a_useless_command_passes_is_vacuous():
    code = {"type": "EXPECTED_OUTPUT", "field": "exit_code", "expected": 2}
    out = lambda v, field="stdout": {"type": "EXPECTED_OUTPUT", "field": field, "expected": v}                                       # noqa: E731
    d = json.loads(body())
    d["checks"].append({"id": "other", "actions": [{"op": "cli", "args": [], "stdin": "2 4"}], "oracle": out("6\n")})
    assert T.null_library_runs(json.dumps(d).encode())["status"] == "OK"
    # review 4, CV3: a command that knows one answer of the test and prints it whatever it is given
    for one in (body(), body(oracle=out({"total": 5}, "json")), body(oracle=out("bad word\n", "stderr")), body(exit_code=3)):
        assert T.null_library_runs(one)["passed_on"] == ["always_one_answer"], one
    assert T.null_library_runs(body(oracle=code))["passed_on"] == ["silent_exit_2", "echoes_input_exit_2"]      # it always refuses
    assert T.null_library_runs(body(oracle={**code, "expected": 0}))["status"] == "VACUOUS"
    assert T.null_library_runs(body(oracle={"type": "EXPECTED_OUTPUT", "field": "stdout", "expected": "2 3"}))["status"] == "VACUOUS"
    assert T.null_library_runs(json.dumps(T.CLI_EXAMPLE).encode())["status"] == "OK"


def test_an_answer_that_no_check_can_read_is_no_failure_that_the_test_has_shown(monkeypatch):
    judge = T.judge
    monkeypatch.setattr(T, "judge", lambda *a: ("UNVERIFIABLE", "UNPARSEABLE_OUTPUT", "no number"))
    got = T.null_library_runs(json.dumps(T.CLI_EXAMPLE).encode())
    assert got["status"] == "UNAVAILABLE" and set(got["runs"].values()) == {"UNVERIFIABLE"} and "cannot read" in got["detail"]
    told = iter([True])
    monkeypatch.setattr(T, "judge", lambda *a: judge(*a) if next(told, False) else ("UNVERIFIABLE", None, ""))
    assert T.null_library_runs(json.dumps(T.CLI_EXAMPLE).encode())["status"] == "OK"                            # it failed on one of them


def _design(**over):
    cmd = {**copy.deepcopy(CMD), **over}
    ob = {"id": "TO-1", "tier": 2, "level": "INTEGRATION", "criteria": ["R.AC1"], "interfaces": ["IF-T"], "contract": {
        "trigger": {"kind": "CLI", "ref": "IF-T"}, "assertions": [{"subject": "output", "operator": "EQUALS", "expected": "it prints 5"}]}}
    return {"interfaces": [cmd], "test_obligations": [ob], "implementation_order": [{"step": 1, "interfaces": ["IF-T"]}]}, ob


TEXTS = {"R.AC1": {"given": "the installed command total", "when": "total reads 2 3", "then": "it prints 5"}}


def test_the_route_runs_a_pure_native_command_from_phase_2_only():
    comp, ob = _design()
    assert obligation_route(ob, comp, criteria_texts=TEXTS, phase=2) == (TEST_HOST_CHECK, None)
    assert obligation_route(ob, comp, criteria_texts=TEXTS, phase=1)[0] is None
    assert cli_only_criteria(comp["interfaces"]) == frozenset() and command_criteria(comp["interfaces"]) == {"R.AC1"}
    analysed = T.analyse_checks(body(), ob, comp, values=["5"], negative=None)
    assert all(c["ok"] is not False for c in analysed.values()), analysed
    other = T.analyse_checks(body().replace(b'"total"', b'"other"'), ob, comp, values=["9"], negative=True)
    assert {k for k, c in other.items() if c["ok"] is False} == {"operation", "values", "negative_case"}


def _values(then: str, *checks: tuple, library: bool = False) -> dict:
    """The values check of a test of (sent, oracle[, exit status]) for a criterion with this Then, whose values the extractor reads."""
    from asmh.req.constraints import criterion_facets
    rows = [{"id": f"c{n}", "actions": [{"op": "call", "fn": "mean", "args": [c[0]]} if library else {"op": "cli", "args": [], "stdin": c[0]}],
             "oracle": c[1], **({"exit_code": c[2]} if len(c) > 2 else {})} for n, c in enumerate(checks)]
    api = {"library": {"headers": ["n/n.hpp"], "link": ["n"], "std": "c++17", "functions": [
        {"name": "mean", "symbol": "n::mean", "params": ["vector<double>"]}]}} if library else {"command": {"name": "total"}}
    comp, ob = _design()
    return T.analyse_checks(json.dumps({"format": T.FORMAT, **api, "checks": rows}).encode(), ob, comp, negative=None, then=then,
                            values=criterion_facets({"given": "", "when": "", "then": then})["then_values"])["values"]


def _out(expected, field="stdout"):
    return {"type": "EXPECTED_OUTPUT", "field": field, "expected": expected}


def test_a_value_of_the_then_that_the_test_only_sends_is_not_checked():
    """FR-08-2: an argument, standard input or a piece of another number passed for the expected value."""
    for then, check in (("it prints 212", ("212.0", _out("3\n"))), ("it prints 5", ("1", _out("15.0\n"))), ("it prints 5", ("15.0", _out("3\n"))),
                        ('it prints "Ann"', ("Ann", _out("Annex\n"))), ("it exits with status 2", ("2", _out(1, "exit_code"))),
                        ("it exits with status 0", ("0", _out("x", "stdout"), 3))):
        got = _values(then, check)
        assert got["ok"] is False and "expected value" in got["detail"], (then, got)
    assert "stand in what the test sends" in _values("it prints 212", ("212.0", _out("3\n")))["detail"]


def test_a_value_of_the_then_that_an_oracle_states_is_checked():
    near = {"type": "NUMERICAL", "field": "result", "reference": 2.5, "abs_tol": 1e-9}
    for then, check, library in (
            ("it prints 212.0", ("1", _out("212\n")), False), ('it prints "total: 5" and exits with status 0', ("2 3", _out("total: 5\n")), False),
            ("it prints 50%", ("1", _out("50%\n")), False), ("it exits with status 2", ("x", _out(2, "exit_code")), False),
            ("it prints 7 and exits with status 3", ("x", _out("7", "stdout"), 3), False), ("it prints the lines 3 and 4", ("x", _out([3, 4], "json")), False),
            ('it prints an object whose "total" is 5', ("x", _out({"total": 5}, "json")), False), ("the answer is 1,000 rows", ("x", _out("1000\n")), False),
            ("the result is within 1e-9 of 2.5", ([2.0, 3.0], near), True), ("mean([2, 3]) returns 2.5", ([2.0, 3.0], near), True)):
        got = _values(then, check, library=library)
        assert got == {"ok": True, "detail": ""}, (then, got)


def test_which_value_is_an_input_is_asked_when_the_then_does_not_say():
    from asmh.verify.test_values import QUESTION
    got = _values("the sum of 2 and 4 is printed as 6", ("2 4", _out("6\n")))
    assert got["ok"] and got["detail"].startswith(QUESTION) and "['2', '4']" in got["detail"]
    assert _values("the sum of 2 and 4 is printed as 6", ("2 4", _out("7\n")))["ok"] is False
    assert _values("mean([2, 3]) returns 2", ([2.0, 3.0], _out(3, "result")), library=True)["ok"] is False


@pytest.mark.parametrize("over", [
    {"semantics": {"operation": "total", "pure": True, "state_effects": ["writes out.txt"]}}, {"semantics": {"operation": "total"}},
    {"semantics": {"operation": "total", "pure": True}}, {"binding": {"language": "PYTHON"}}, {"binding": None}, {"kind": "LIBRARY_API"}])
def test_every_other_command_keeps_the_journey_and_both_copies_agree(over):
    comp, ob = _design(**over)
    i = comp["interfaces"][0]
    assert not is_tested_command(i) and not COV.is_tested_command(i)
    if i["kind"] == "CLI_COMMAND":
        assert cli_only_criteria(comp["interfaces"]) == COV.cli_only_criteria(comp) == {"R.AC1"}
        assert obligation_route(ob, comp, criteria_texts=TEXTS, phase=2)[0] != TEST_HOST_CHECK


def test_coverage_needs_a_tier_2_obligation_and_product_validation_still_observes_the_command():
    comp, ob = _design()
    assert COV.is_tested_command(comp["interfaces"][0]) and COV.cli_only_criteria(comp) == set()
    assert COV.derive_coverage(comp, ["R.AC1"])["verdict"] == "COMPLETE"
    ob["tier"] = 1
    assert COV.derive_coverage(comp, ["R.AC1"])["criteria_without_test_obligation"] == ["R.AC1"]
    assert cli_only_errors({}, comp["interfaces"], lambda x: True, cli_checks=True)               # no journey or check: refused
    two = {**comp, "interfaces": comp["interfaces"] + [{**copy.deepcopy(CMD), "id": "IF-I", "semantics": {"pure": False, "state_effects": ["installs"]}}]}
    assert COV.cli_only_criteria(two) == cli_only_criteria(two["interfaces"]) == {"R.AC1"}             # one of its commands writes


# ------------------------------------------------------------------ review 4, D-6: a plane of phase 1 on this code
def test_at_phase_1_a_pure_native_command_keeps_the_journey_in_every_reader():
    """What phase 1's line decides: the criterion belongs to CR-0018's product-validation journey (and P07
    refuses the design, because phase 1 builds Python only). Trusted: the plane's deployed phase."""
    comp, ob = _design()
    i = comp["interfaces"][0]
    assert not is_tested_command(i, phase=1) and not COV.is_tested_command(i, phase=1)
    assert cli_only_criteria([i], phase=1) == COV.cli_only_criteria(comp, phase=1) == {"R.AC1"}
    assert "runs Python only" in obligation_route(ob, comp, criteria_texts=TEXTS, phase=1)[1]        # the journey's route, then its needs
    scope = {p: system_scope(comp, ("R.AC1",), phase=p) for p in (1, 2)}
    assert [e["id"] for e in scope[1]["expected"]] == [] and [e["id"] for e in scope[2]["expected"]] == ["TO-1"]
    ob["tier"] = 1
    assert COV.derive_coverage(comp, ["R.AC1"], phase=1)["criteria_without_test_obligation"] == []
    assert COV.derive_coverage(comp, ["R.AC1"], phase=2)["criteria_without_test_obligation"] == ["R.AC1"]


READERS = {"is_tested_command", "cli_only_criteria", "current_cli_only_criteria", "derive_coverage", "satisfaction", "check_submitted_report", "system_scope",
           "task_expected", "configuration_problems", "criteria_by_product_validation", "submission_findings", "instruction_lines", "objective_text"}


def test_every_reader_of_a_design_in_the_product_code_says_the_phase():
    """A call that leaves the phase out reads the design by this code's newest phase, whatever the plane is deployed at."""
    seen, silent = set(), []
    for f in sorted((ROOT / "asmh").rglob("*.py")):
        for n in ast.walk(ast.parse(f.read_text())):
            if isinstance(n, ast.Call) and (name := getattr(n.func, "id", getattr(n.func, "attr", None))) in READERS:
                seen.add(name)
                if "phase" not in {k.arg for k in n.keywords}:
                    silent.append(f"{f.relative_to(ROOT)}:{n.lineno} {name}")
    assert silent == [] and seen >= READERS - {"satisfaction", "criteria_by_product_validation"}


@pytest.mark.parametrize("phase", [1, 2])
def test_the_plane_hands_its_deployed_phase_to_every_reader(phase, base_registry):  # noqa: F811
    store = InMemoryStateStore()
    p = IF.Platform(store, policy_engine=IF._policy_engine(base_registry, store), deployed_phase=phase)
    assert p.cp.engine.deployed_phase == phase
