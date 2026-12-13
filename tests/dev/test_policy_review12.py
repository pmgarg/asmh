"""Checkpoint 12 review corrections in the policy engine and enforcement point (S1.4.1, K6 sections 3-5):
P03 a MODIFY is re-decided (type/target kept, input schema, deny floor, the same bundle) before it is returned and
again immediately before execution; P04 one bundle snapshot per decision (evaluation, log and returned ref)."""
from __future__ import annotations

from types import SimpleNamespace as NS

import pytest

from asmh.core.api import InMemoryStateStore, PolicyDenied, record_digest
from asmh.policy.api import PolicyEngine
from asmh.policy.pep import PolicyEnforcementPoint
from tests.dev.policy_fixtures import action_input


def decisions(store):
    return [e.payload for e in store.iter_events() if e.type == "policy.decided"]


class FakePdp:
    """A decision point that answers from a script: first the original query, then the re-decision of the
    modified action (stands for a signed bundle that tries to MODIFY its way past the floor)."""

    def __init__(self, *answers):
        self.answers, self.seen = list(answers), []

    def query(self, inp, timeout_s=None):
        self.seen.append(inp)
        a = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        return a(inp) if callable(a) else a


class FakeRegistry:
    def __init__(self, *snapshots):
        self.snapshots, self.calls = list(snapshots), 0

    def active(self):
        self.calls += 1
        return self.snapshots[min(self.calls - 1, len(self.snapshots) - 1)]


def bundle(name, pdp):
    return (NS(ref=lambda: {"version": name, "digest": "sha256:" + (name * 64)[:64]}, digest=name), pdp)


def modify(params, target="shell", type_="tool.call"):
    return {"decision": "MODIFY", "reasons": ["m"], "obligations": [],
            "modified_action": {"type": type_, "target": target, "params": params}}


ALLOW = {"decision": "ALLOW", "reasons": ["ok"], "obligations": []}
DENY = {"decision": "DENY", "reasons": ["no"], "obligations": []}
SHELL = action_input("tool.call", "shell", {"argv": ["pytest", "-q"], "network": "host"})


@pytest.mark.parametrize("name,first,again,reason", [
    ("floor", modify({"argv": ["bash", "-c", "rm -rf /"]}), ALLOW, "deny_floor:destructive_command:rm"),
    ("floor_sudo", modify({"argv": ["sudo", "pytest"]}), ALLOW, "deny_floor:privilege_escalation:sudo"),
    ("target", modify({"argv": ["pytest"]}, target="write_file"), ALLOW, "modified_action_changes_type_or_target"),
    ("type", modify({"argv": ["pytest"]}, type_="net.egress"), ALLOW, "modified_action_changes_type_or_target"),
    ("bundle_denies_it", modify({"argv": ["pytest"], "network": "none"}), DENY, "modified_action_not_authorized"),
    ("bundle_modifies_again", modify({"argv": ["pytest"], "network": "none"}),
     modify({"argv": ["pytest"], "network": "bridge"}), "modified_action_not_authorized"),
    ("schema", modify({"argv": ["pytest"], "x": float("nan")}), ALLOW, None),
])
def test_p03_a_modify_is_decided_again_before_it_is_returned(name, first, again, reason):
    store = InMemoryStateStore()
    eng = PolicyEngine(FakeRegistry(bundle("a", FakePdp(first, again))), store)
    d = eng.decide(SHELL)
    assert d["decision"] == "DENY", d
    if reason:
        assert d["reasons"] == ["modified_action_refused", reason], d
    assert decisions(store)[-1]["decision"] == "DENY"


def test_p03_a_modify_that_holds_up_is_returned_with_its_digest():
    params = {"argv": ["pytest", "-q"], "network": "none"}
    pdp = FakePdp(modify(params), ALLOW)
    d = PolicyEngine(FakeRegistry(bundle("a", pdp)), InMemoryStateStore()).decide(SHELL)
    assert d["decision"] == "MODIFY" and d["modified_action"]["params"] == params
    assert d["modified_action"]["params_digest"] == record_digest(params)
    assert pdp.seen[1]["action"]["params"] == params                       # the re-decision saw the modified params


def test_p03_base_bundle_shell_network_modify_still_returned(base_registry):
    d = PolicyEngine(base_registry, InMemoryStateStore()).decide(SHELL)
    assert d["decision"] == "MODIFY" and d["modified_action"]["params"]["network"] == "none", d


class ScriptedEngine:
    def __init__(self, first, again):
        self.first, self.again, self.rechecked = first, again, []

    def decide(self, inp):
        return self.first

    def recheck(self, inp):
        self.rechecked.append(inp)
        return self.again

    def run_denials(self, run_id):
        return 0


def _mod(params, **kw):
    m = modify(params, **kw)
    m["modified_action"]["params_digest"] = record_digest(params)
    return m


def test_p03_pep_re_decides_immediately_before_execution():
    params = {"argv": ["pytest"], "network": "none"}
    ran = []
    for again, runs in ((ALLOW, True), (DENY, False), (_mod({"argv": ["x"], "network": "none"}), False),
                        (_mod(params), True)):
        eng = ScriptedEngine(_mod(params), again)
        pep = PolicyEnforcementPoint(eng)
        if runs:
            pep.enforce(SHELL, lambda a: ran.append(a))
            assert ran[-1]["params"] == params
        else:
            with pytest.raises(PolicyDenied):
                pep.enforce(SHELL, lambda a: ran.append(("ran", a)))
        assert eng.rechecked and eng.rechecked[-1]["action"]["params"] == params
    assert not any(isinstance(r, tuple) for r in ran)


def test_p03_pep_refuses_a_modify_that_changes_the_target_without_running_it():
    eng = ScriptedEngine(_mod({"path": "x"}, target="write_file"), ALLOW)
    with pytest.raises(PolicyDenied, match="type or target"):
        PolicyEnforcementPoint(eng).enforce(SHELL, lambda a: pytest.fail("executed"))


def test_p04_one_snapshot_evaluates_logs_and_is_returned():
    """The registry swaps its active bundle between calls (a replacement during the query): the decision, the log
    and the returned ref all name the snapshot that evaluated it."""
    a_pdp, b_pdp = FakePdp(ALLOW), FakePdp(DENY)
    reg = FakeRegistry(bundle("a", a_pdp), bundle("b", b_pdp))
    store = InMemoryStateStore()
    d = PolicyEngine(reg, store).decide(action_input("tool.call", "read_file", {"path": "x"}))
    assert reg.calls == 1
    assert d["decision"] == "ALLOW" and d["bundle"]["version"] == "a"
    assert decisions(store)[-1]["bundle_version"] == "a" and not b_pdp.seen


def test_p04_modify_recheck_uses_the_same_snapshot():
    params = {"argv": ["pytest"], "network": "none"}
    a_pdp, b_pdp = FakePdp(modify(params), ALLOW), FakePdp(DENY)
    reg = FakeRegistry(bundle("a", a_pdp), bundle("b", b_pdp))
    d = PolicyEngine(reg, InMemoryStateStore()).decide(SHELL)
    assert d["decision"] == "MODIFY" and d["bundle"]["version"] == "a" and len(a_pdp.seen) == 2 and not b_pdp.seen
