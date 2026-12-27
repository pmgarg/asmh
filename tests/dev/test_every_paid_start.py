"""One list of everything in the repository that can start a paid model call, with the checks each start makes before its first one
(FR-CT-02, FR-IN-05, owner decisions 4, 12 and 21, CR-0098; avoid list kind 16). The list is found, not remembered: every function outside
the tests that names the provider or its key file is either a start in PAID_STARTS or stands in NOT_A_START with its reason.

What it trusts: the source of this checkout. That each check refuses is shown by its own tests; this file shows that no start leaves
one out or makes it too late."""
from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
PROVIDER = ("api.anthropic.com", "anthropic-api-key")

# (file, function): (the checks in any order, the call that opens the paid part)
PAID_STARTS = {
    ("tests/dev/kvm_real_model_trial.py", "_drive"): (
        {"require_gate_pass", "_governance_register", "owner_signed_policy", "owner_signed_protocol", "require_protected_runner",
         "require_product_vm", "require_qualified_verifier", "protected_prechecks"}, "drive_trial"),
    ("tests/dev/kvm_rm_research_slice.py", "test_the_research_to_code_slice"): (
        {"require_gate_pass", "refuse_recorded_suite", "_governance_register", "owner_signed_policy", "owner_signed_protocol", "require_protected_runner",
         "require_product_vm"}, "drive"),
    ("tests/dev/kvm_rm_slice2_t2.py", "test_the_paired_simdjson_extension_task"): (
        {"require_gate_pass", "refuse_recorded_suite", "_governance_register", "owner_signed_policy", "owner_signed_protocol", "require_protected_runner",
         "require_product_vm"}, "drive"),
    ("tests/dev/design_eval_model.py", "test_the_set_with_the_configured_model"): (
        {"paid_run", "owner_signed_protocol", "require_protected_runner"}, "paid_gateway"),
    ("tests/dev/kvm_explorer_model_run.py", "test_model_policy_explores_the_real_product_within_budget"): (
        {"owner_signed_run"}, "paid_gateway"),                               # public sample data only
    ("tests/dev/research_level1_run.py", "Model.opened"): ({"owner_signed_run"}, "paid_gateway"),
    ("tools/pi_smoke.py", "main"): ({"ledger_file_problem", "require_trusted", "require_gate_pass", "require_owner"}, "PiPlatform"),
    ("tools/bench_env.py", "trial"): (
        {"benchmark_reservation", "require_paid_identity", "require_replay_gate", "require_owner_signatures"}, "benchmark_gateway"),
    ("tools/pipeline_baseline.py", "VmExecutor.__init__"): (
        {"require_paid_identity", "require_replay_gate", "require_owner_signatures"}, "BaselineFolder")}
NOT_A_START = {
    ("tests/dev/paid_gateway.py", "provider_key"): "where the key lies, for the starts below, which make their checks first",
    ("tests/dev/paid_gateway.py", "gateway"): "the route a start opens after its checks",
    ("asmh/security/secrets.py", ""): "the default place of the key file",
    ("tests/dev/cp21_arms_world.py", "World.__init__"): "a scripted provider in this process",
    ("tests/dev/paid_baseline_process.py", "main"): "a scripted provider in this process",
    ("tests/dev/zone_services.py", "deployment"): "test services with a made-up key",
    ("tests/dev/kvm_real_model_trial.py", "_real_model"): "the model route `_drive` composes, after its checks",
    ("tests/dev/protected_composition.py", "provider_key_places"): "the check that a trial can reach no key",
    ("tools/bench_env.py", "boot"): "the isolation probe: a made-up model and key, no upstream",
    ("tools/bench_env.py", "check_key"): "asks for the list of models, which is free, after require_paid_identity",
    ("tools/pipeline_baseline.py", ""): "the table of upstreams",
    ("tools/pipeline_baseline.py", "regrade"): "grades stored answers again, no model",
    ("tools/scan_retained_snapshots.py", ""): "looks for a key in old snapshots",
    ("tools/setup_zones.py", "document"): "the owner's setup of the broker, which holds each run to its signed approval"}


def functions(tree: ast.Module):
    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            for m in node.body:
                if isinstance(m, ast.FunctionDef):
                    yield f"{node.name}.{m.name}", m
        elif isinstance(node, ast.FunctionDef):
            yield node.name, node
        else:
            yield "", node


def namers() -> set[tuple[str, str]]:
    found = set()
    for path in [*ROOT.glob("asmh/**/*.py"), *ROOT.glob("tools/**/*.py"), *ROOT.glob("tests/dev/*.py")]:
        if path.name.startswith("test_") or not any(w in (text := path.read_text(encoding="utf-8")) for w in PROVIDER):
            continue
        for name, node in functions(ast.parse(text)):
            docs = {id(n.value) for n in ast.walk(node) if isinstance(n, ast.Expr)}
            if any(isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docs and any(w in n.value for w in PROVIDER)
                   for n in ast.walk(node)):
                found.add((path.relative_to(ROOT).as_posix(), name))
    return found


def missing_or_late(source: str, function: str, checks: set[str], opens: str) -> list[str]:
    body = dict(functions(ast.parse(source)))[function]
    calls: dict[str, int] = {}
    for n in ast.walk(body):
        if isinstance(n, ast.Call):
            for f in (n.func, *(a for a in n.args if getattr(n.func, "attr", getattr(n.func, "id", "")) == "with_deployed_keys")):
                name = getattr(f, "attr", getattr(f, "id", ""))                # with_deployed_keys(check) calls the check
                calls[name] = min(calls.get(name, n.lineno), n.lineno)
    return sorted(c for c in checks if calls.get(c, 10**9) >= calls[opens])


def test_whoever_names_the_provider_is_a_known_start_or_has_a_reason():
    found, known = namers(), set(PAID_STARTS) | set(NOT_A_START)
    assert found - known == set(), "a new paid start needs its checks in PAID_STARTS, anything else a reason in NOT_A_START"
    stale = {k for k in NOT_A_START if k not in found}
    assert stale == set(), stale
    users = {p.relative_to(ROOT).as_posix() for p in (ROOT / "tests/dev").glob("*.py") if p.name != Path(__file__).name
             and any(isinstance(n, ast.Call) and getattr(n.func, "id", getattr(n.func, "attr", "")) == "_real_model"
                     for n in ast.walk(ast.parse(p.read_text(encoding="utf-8"))))}
    assert {u for u in users if not u.startswith("tests/dev/test_")} == {
        "tests/dev/kvm_real_model_trial.py", "tests/dev/kvm_rm_research_slice.py", "tests/dev/kvm_rm_slice2_t2.py", "tests/dev/cp21_trial_drive_drill.py"}


@pytest.mark.parametrize("start", PAID_STARTS, ids=lambda s: s[0].rsplit("/", 1)[-1])
def test_every_paid_start_makes_all_its_checks_before_its_first_call(start):
    (file, function), (checks, opens) = start, PAID_STARTS[start]
    source = (ROOT / file).read_text(encoding="utf-8")
    assert missing_or_late(source, function, checks, opens) == []
    lines = source.splitlines()
    for check in sorted(checks):                                # the test's own control: without the check it fails
        without = "\n".join(re.sub(rf"\b{check}(?=[()])", "print", line) if "def " not in line else line for line in lines)
        assert missing_or_late(without, function, checks, opens) == [check]
