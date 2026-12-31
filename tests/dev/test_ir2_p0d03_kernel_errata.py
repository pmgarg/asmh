"""P0D-03 (CR-0099): in twelve places the frozen reference kernel differs from the words of K2, the SRS or the LLD. The words decide and
the product follows them. The tests here show both sides, so that nobody takes the kernel for the oracle there: they fail when the kernel
changes, and when the product does what the kernel does. The names of the twelve, the test of each and every comparison with the kernel
stand in tests/dev/kernel_differences.py; the last tests here hold that list to the test files (DEC28, CR-0099)."""
import ast
import sys
from pathlib import Path
from types import SimpleNamespace as NS

import pytest

from asmh.gates.api import WaiverView, evaluate_gate
from asmh.sched.leases import EXPIRY_LIMIT, LeaseManager
from asmh.sched.scheduler import SchedulerGuards
from asmh.verify import journeys as J
from asmh.verify import oracles as OR
from tests.dev.kernel_differences import COMPARISONS, DIFFERENCES, left_out
from tests.dev.test_gate_evaluator import CAT, LATER, NOW, all_pass, ev, rec

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "design" / "baseline" / "tools"))
from asmh_ref import kernel, oracles as ROR, predicates as P, product_validation as RPV  # noqa: E402  (read-only executable specification)


def test_a_mandatory_item_that_cannot_be_verified_fails_the_gate(monkeypatch):
    """K2 G05: "a mandatory item FAIL or UNVERIFIABLE". The kernel gives neither G04 nor G05."""
    monkeypatch.setattr(P, "_gate_items", lambda K, e: ({"items": [{"id": "m", "mandatory": True}]}, {"m": "UNVERIFIABLE"}))
    assert [bool(g(None, "gate", {}, None, {})[0]) for g in (P.gate_items_pass, P.gate_items_fail)] == [False, False]
    gate = "FUNCTIONALITY"
    items = all_pass(gate)
    assert evaluate_gate(CAT, rec(gate, items), NOW).state == "PASS"
    items[0] = ev(items[0].item, "UNVERIFIABLE", gate=gate)
    assert evaluate_gate(CAT, rec(gate, items), NOW).state == "FAIL"


def test_a_gate_that_misses_its_threshold_does_not_pass(monkeypatch):
    """K2 G04: "every mandatory item PASS and the weighted score of non-mandatory items >= threshold". The kernel knows no threshold: the gate
    passes there."""
    items = [{"id": "REQ-1", "mandatory": True}, {"id": "REQ-2", "mandatory": True}, {"id": "REQ-3", "mandatory": False}]
    found = {"REQ-1": "PASS", "REQ-2": "PASS", "REQ-3": "FAIL"}
    monkeypatch.setattr(P, "_gate_items", lambda K, e: ({"items": items}, found))
    assert [bool(g(None, "gate", {}, None, {})[0]) for g in (P.gate_items_pass, P.gate_items_fail)] == [True, False]
    assert [(i.id, i.mandatory) for i in CAT.items_of("REQUIREMENTS")] == [(i["id"], i["mandatory"]) for i in items]
    assert evaluate_gate(CAT, rec("REQUIREMENTS", [ev(i, o) for i, o in found.items()]), NOW).state == "FAIL"


@pytest.mark.parametrize("second,waived", [("PASS", True), ("UNVERIFIABLE", False), ("FAIL", False)])
def test_a_waiver_for_one_item_carries_no_unverifiable_one_through(monkeypatch, second, waived):
    """K2 G06: "every failing item is waivable and covered by an ACTIVE waiver". The kernel counts FAIL only."""
    gate, (a, b) = next((g, w[:2]) for g in CAT.gates if len(w := [i.id for i in CAT.items_of(g) if i.waivable]) > 1)
    found = {**{i.id: "PASS" for i in CAT.items_of(gate)}, a: "FAIL", b: second}
    monkeypatch.setattr(P, "_gate_items", lambda K, e: ({"items": [{"id": i} for i in found]}, found))
    k = NS(db={"waiver": {"w": {"state": "ACTIVE", "gate": gate, "items": [a]}}})
    assert bool(P.waivers_cover_failures(k, "gate", {"gate": gate}, None, {})[0]) == (second != "FAIL")
    w = WaiverView("apr_01J00000000000000000000009", gate, (a,), "ACTIVE", LATER, True)
    got = evaluate_gate(CAT, rec(gate, [ev(i, o, gate=gate) for i, o in found.items()], waivers=(w,)), NOW).state
    assert got == ("WAIVED" if waived else "FAIL")


def test_the_kernel_checks_an_experiment_budget_and_reserves_none():
    """FR-RS-08: "a separate experiment budget". Two tasks that may spend 18 are leased on 10. (Phase 1 leases no experiment; phase 2
    reserves the grant in the transaction of the lease.)"""
    k = NS(budget=10.0, clock=0, LEASE_TTL=60, obligation_set=lambda e: {"expected": []})
    for _ in range(2):
        task = {"budget": 1.0, "experiment_budget": 8.0}
        assert P.budget_reserved(k, "task", task, None, {})[0]
        kernel.Kernel.eff_lease_grant(k, "task", task, None, {})
    assert k.budget == 8.0


@pytest.mark.parametrize("expiries,restarts", [(0, True), (EXPIRY_LIMIT - 1, True), (EXPIRY_LIMIT, False)])
def test_a_lost_lease_is_counted_on_its_own(expiries, restarts):
    """K2 T05/T08: "lease-expiry count <= infra limit". The kernel refuses the first lost lease on the last attempt."""
    assert not P.lease_expiry_within_limit(None, "task", {"lease_expiries": expiries, "attempts": P.MAX_ATTEMPTS}, None, {})[0]
    task = NS(entity_id="t", state="RUNNING", data={"attempts": P.MAX_ATTEMPTS, "lease_expiries": expiries})
    said = LeaseManager._within_limit(NS(_task_of=lambda ctx: task, expiry_limit=EXPIRY_LIMIT), NS())
    assert (said is True) == restarts


def test_a_folder_inside_a_held_one_is_not_free():
    """FR-TG-03: one builder on a working tree. The kernel compares write scopes as exact strings."""
    held = {"id": "a", "state": "RUNNING", "write_scope": ["src"]}
    assert P.write_lease_free(NS(db={"task": {"a": held}}), "task", {"id": "b", "write_scope": ["src/a"]}, None, {})[0]
    builder = {"role": "builder", "workspace": "rw", "project_id": "p"}
    a = NS(entity_id="a", state="RUNNING", data={**builder, "write_scope": ["src"]})
    b = NS(entity_id="b", state="READY", data={**builder, "write_scope": ["src/a"]})
    ctx = NS(entity=b, view=NS(projections=lambda kind: [a, b]))
    ok, why = SchedulerGuards.write_lease_free(NS(_data=lambda ctx: ctx.entity.data, parallel=None), ctx)
    assert not ok and "held by a" in why


def test_a_gate_whose_failures_are_waived_is_not_failed_again(monkeypatch):
    """K2 G05: "... with no valid waiver". The kernel asks for no waiver there."""
    gate, item = next((g, i.id) for g in CAT.gates for i in CAT.items_of(g) if i.waivable and i.mandatory)
    found = {**{i.id: "PASS" for i in CAT.items_of(gate)}, item: "FAIL"}
    monkeypatch.setattr(P, "_gate_items", lambda K, e: ({"items": [{"id": i, "mandatory": True} for i in found]}, found))
    k = NS(db={"waiver": {"w": {"state": "ACTIVE", "gate": gate, "items": [item]}}})
    assert P.waivers_cover_failures(k, "gate", {"gate": gate}, None, {})[0] and P.gate_items_fail(k, "gate", {"gate": gate}, None, {})[0]
    seen = [ev(i, o, gate=gate) for i, o in found.items()]
    waiver = WaiverView("apr_01J00000000000000000000009", gate, (item,), "ACTIVE", LATER, True)
    assert evaluate_gate(CAT, rec(gate, seen, waivers=(waiver,)), NOW).state == "WAIVED"
    assert evaluate_gate(CAT, rec(gate, seen), NOW).state == "FAIL"


# ---------------------------------------------------------------------------------------------- rules of product validation
def answered(*observations, latency=None):
    return [{"observation": o, "t_ms": None, "latency_ms": latency, "unauthenticated": False} for o in observations]


@pytest.mark.parametrize("cid", ["C-ITEM-MISSING-404", "C-UNKNOWN", "C-NOT_RUN"])
def test_a_failure_whose_text_holds_a_word_is_a_failure(cid):
    """FR-VR-34: a check that failed is a failure. The kernel reads "undecided" from the words of the reason, the name of the check among them."""
    m = {"journeys": [], "checks": [{"id": cid}]}
    seen = {"phases": dict.fromkeys(RPV.PHASES, "PASS"), "checks": [{"id": cid, "verdict": "FAIL", "reason": "expected 404, observed 200"}],
            "journeys": [], "exploration": {"completed": True, "findings": []}}
    assert RPV.derive_product_verdict(seen, m)["verdict"] == "UNVERIFIABLE" and J.derive_product_verdict(seen, m)["verdict"] == "FAIL"


def test_the_kernel_calls_an_incomplete_answer_undecided():
    """FR-VR-33: the product answered 200 and left out the value the criterion asks for: a wrong answer."""
    oracle, get = {"type": "EXPECTED_OUTPUT", "field": "body.state", "expected": "PAID"}, {"op": "api", "path": "/x"}
    assert ROR.evaluate(oracle, answered({"code": 200, "body": {}}))[0] == "UNVERIFIABLE"
    said = [{**o, "action": get} for o in answered({"code": 200, "body": {}})]
    assert OR.decide(oracle, said)[0] == "FAIL"


@pytest.mark.parametrize("value", [None, float("nan")])
def test_an_oracle_that_expects_nothing_passes_nothing(value):
    """FR-VR-33: a check is decided by an expectation that comes from the requirement. Without one the kernel compares with nothing and may PASS."""
    oracle = {"type": "EXPECTED_OUTPUT", "field": "a"}
    assert OR.evaluate(oracle, answered({"a": value})) == ("UNVERIFIABLE", "no expected value in the oracle")
    assert ROR.evaluate(oracle, answered({"a": None}))[0] == "PASS"


@pytest.mark.parametrize("latency", [True, -5.0, float("-inf")])
def test_a_latency_that_nobody_measured_is_none(latency):
    """FR-VR-35: performance is judged by measurements. The kernel counts every number, and passes a product by a time below zero."""
    oracle = {"type": "PERFORMANCE", "quantile": 0.95, "max_ms": 200, "min_samples": 20}
    seen = answered(*[{"code": 200}] * 20, latency=latency)
    assert ROR.evaluate(oracle, seen)[0] == "PASS" and OR.evaluate(oracle, seen)[0] == "UNVERIFIABLE"


# ---------------------------------------------------------------------------------------------- the list and the test files
HERE = Path(__file__).resolve().parent
# these use the kernel's files and take no expected answer from them
NO_COMPARISON = {
    "test_ir2_p0d03_kernel_errata": "shows the differences themselves",
    "test_reference_kernel_cr0009": "tests the approved overlay of the kernel, not the product",
    "test_product_validation": "the kernel's simulated product is the product under test there",
    "test_product_journeys::test_exhausted_exploration_is_unverifiable_never_pass": "the simulated product is the product under test",
    "test_kernel_conformance::test_every_transition_was_committed_on_both_sides": "counts what the comparison covered",
    "test_kernel_conformance::test_cr_0011_changes_exactly_one_coupled_choice": "tests the approved overlay of the kernel",
    "test_kernel_conformance::test_the_oracle_detects_an_engine_that_breaks_a_coupling": "shows that the comparison finds a fault",
    "test_formal": "reads that no model imports the kernel", "test_structural_conformance": "reads the names in the kernel's own tests",
    "test_explorer_job": "the kernel's simulated product is the product under test there",
    "test_regression_scenarios": "the kernel's simulated product is the product under test there",
    "test_at_audit_product": "names the kernel in its text only", "test_generators_refuse_unknown_arguments": "names tools",
}


def uses_of_the_kernel(path: Path) -> dict[str, set[str]]:
    """The tests of a file that reach the kernel, by themselves or through a helper of the file -> the names they pass to `left_out`."""
    text = path.read_text()
    tree = ast.parse(text)
    known = {a.asname or a.name for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom))
             for a in n.names if (getattr(n, "module", None) or a.name).startswith("asmh_ref")}
    body = {n.name: n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.ClassDef))}
    names = {k: {x.id for x in ast.walk(n) if isinstance(x, ast.Name)} | {a.arg for x in ast.walk(n) if isinstance(x, ast.arguments) for a in x.args}
             for k, n in body.items()}
    reach = {k for k, n in body.items() if names[k] & known or "asmh_ref" in (ast.get_source_segment(text, n) or "")}
    says = {k: {c.args[0].value for c in ast.walk(n) if isinstance(c, ast.Call) and getattr(c.func, "id", "") == "left_out"
                and c.args and isinstance(c.args[0], ast.Constant)} for k, n in body.items()}
    while more := {k for k in body if k not in reach and names[k] & reach}:
        reach |= more

    def said(k, seen):
        return says[k] | {x for h in names[k] & set(body) - seen for x in said(h, seen | {h})}
    return {k: said(k, {k}) for k in reach if k.startswith("test_")}


def test_every_comparison_with_the_kernel_is_listed_with_what_it_leaves_out():
    """Nobody leaves out a further difference without naming it, and nobody adds a comparison that the list does not know."""
    found = {f"{f.stem}::{t}": names for f in sorted(HERE.glob("test_*.py")) if "asmh_ref" in f.read_text() and f.stem not in NO_COMPARISON
             for t, names in uses_of_the_kernel(f).items()}
    found = {k: v for k, v in found.items() if k not in NO_COMPARISON}
    assert found == {k: set(v) for k, v in COMPARISONS.items()}
    assert {x for v in COMPARISONS.values() for x in v} <= set(DIFFERENCES)


@pytest.mark.parametrize("name", sorted(DIFFERENCES))
def test_every_difference_has_a_test_of_its_own(name):
    assert DIFFERENCES[name]
    for t in DIFFERENCES[name]:
        file, test = t.split("::")
        assert test in {n.name for n in ast.parse((HERE / f"{file}.py").read_text()).body if isinstance(n, ast.FunctionDef)}, t


def test_a_difference_that_the_text_does_not_name_is_no_excuse():
    assert left_out("gate_items_fail", True) is True and left_out("gate_items_fail", False) is False
    with pytest.raises(KeyError, match="amend its text first"):
        left_out("something_else", True)
