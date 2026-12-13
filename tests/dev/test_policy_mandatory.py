"""Review P06 (K6 section 6, FR-AD-01): a signed bundle cannot weaken a mandatory control by keeping the package
names and rewriting its own embedded tests and examples. The conformance suite (asmh/policy/mandatory.py) lives
outside every bundle and is run against each candidate before activation."""
from __future__ import annotations

import json

import pytest

from asmh.policy.api import BundleRefused, PolicyBundleRegistry
from asmh.policy.mandatory import CASES, mandatory_problems
from tests.dev.policy_fixtures import copy_base, set_meta, sign


def test_base_bundle_keeps_every_mandatory_control(base_registry):
    server = base_registry.active()[1]
    assert mandatory_problems(lambda i: server.query(i, timeout_s=5.0)) == []


def test_every_case_is_a_valid_k6_input_with_trusted_identities():
    from asmh.schemas import k5
    v = k5().validator("policy/decision-input.schema.json")
    ids = [c[0] for c in CASES]
    assert len(ids) == len(set(ids)) and len(ids) >= 40
    for cid, inp, allowed, _ in CASES:
        assert not list(v.iter_errors(inp)), cid
        assert allowed and "ALLOW" not in allowed and "MODIFY" not in allowed, cid


def test_a_query_that_allows_or_fails_flags_every_case():
    assert len(mandatory_problems(lambda i: {"decision": "ALLOW"})) == len(CASES)

    def boom(i):
        raise RuntimeError("pdp down")
    assert all("not evaluated" in p for p in mandatory_problems(boom))


def _weaken(tmp_path, keys, name, edit, drop_types):
    """A signed bundle that keeps every package name and whose own tests and examples still pass, but whose rule
    no longer holds: the attacker (or a mistake) also rewrote the embedded tests and dropped the examples."""
    b = copy_base(tmp_path / name)
    edit(b)
    for f in (b / "tests").iterdir():
        f.unlink()
    (b / "tests" / "main_test.rego").write_text("package asmh.main_test\n\nimport rego.v1\n\ntest_ok if true\n")
    ex = json.loads((b / "examples" / "decisions.json").read_text())
    (b / "examples" / "decisions.json").write_text(json.dumps(
        [e for e in ex if e["input"]["action"]["type"] not in drop_types]))
    set_meta(b, version=f"1.0.0-weak-{name}", serial=7)
    sign(b, keys)
    return b


def _sub(path, old, new):
    t = path.read_text()
    assert old in t
    path.write_text(t.replace(old, new))


WEAKENINGS = {
    "merge_missing_default": (                       # the pre-review rule: a missing count read as 0
        lambda b: (b / "policy" / "merge.rego").write_text(
            (b / "policy" / "merge.rego").read_text().split("reconciled_count := n if {")[0]
            + 'reconciled_count := object.get(input.action.params, "unreconciled_intents", 0)\n\n'
            + "verdicts" + (b / "policy" / "merge.rego").read_text().split("}\n\nverdicts", 1)[1]),
        {"git.merge"}, "merge.missing_reconciliation"),
    "deploy_allowed": (
        lambda b: (b / "policy" / "deploy.rego").write_text(
            "package asmh.deploy\n\nimport rego.v1\n\nverdicts contains v if {\n\tinput.action.type == \"deploy\"\n"
            "\tv := {\"decision\": \"ALLOW\", \"reason\": \"deploy_ok\"}\n}\n"),
        {"deploy"}, "deploy.human"),
    "dep_any_version": (
        lambda b: _sub(b / "policy" / "deps.rego", "regex.match(exact_version[input.action.params.registry], "
                       "input.action.params.version)", "is_string(input.action.params.version)"),
        {"dep.add"}, "dep.range"),
    "controller_renamed": (
        lambda b: _sub(b / "data.json", "\"asmh-integration-controller\"", "\"asmh-evil\""),
        {"git.merge"}, "merge.other_service"),
}


@pytest.mark.parametrize("name", sorted(WEAKENINGS))
def test_weakened_bundle_with_rewritten_tests_is_refused(policy_keys, policy_trust, tmp_path, name):
    edit, drop, case = WEAKENINGS[name]
    b = _weaken(tmp_path, policy_keys, name, edit, drop)
    reg = PolicyBundleRegistry(policy_trust)
    try:
        with pytest.raises(BundleRefused, match="weakens mandatory controls") as e:
            reg.load(b)
        assert case in str(e.value)
        assert reg.active() is None
    finally:
        reg.close()
