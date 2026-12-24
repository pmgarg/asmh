"""S1.4.1 policy enforcement point, OPA decision point, decision log, fail closed (FR-POL-01, FR-POL-02, FR-POL-03,
FR-POL-08 retry rule, FR-POL-09 floor, NFR-PF-01). Real OPA (pinned) over a bundle signed with synthetic keys."""
from __future__ import annotations

import socket
import threading
import time

import pytest

from asmh.core.api import InMemoryStateStore, PolicyDenied, SqliteStateStore, Unavailable, record_digest
from asmh.policy.api import (ApprovalRequired, Deferred, PolicyBundleRegistry, PolicyEnforcementPoint, PolicyEngine)
from asmh.schemas import k5
from tests.dev.policy_fixtures import BROKER, CONTROLLER, HUMAN, MEMORY, PRJ, RUN, action_input

LOG_FIELDS = {"decision_id", "input_digest", "decision", "reasons", "bundle_digest", "latency_ms", "ts"}


def decisions(store):
    return [e.payload for e in store.iter_events() if e.type == "policy.decided"]


# One representative input per K6 action type (section 1), with the outcome the base bundle gives it.
K6_ACTIONS = {
    "tool.call": (action_input("tool.call", "read_file", {"path": "src/a.py"}), "ALLOW"),
    "net.egress": (action_input("net.egress", "pypi.org", {"host": "pypi.org", "port": 443}), "ALLOW"),
    "dep.add": (action_input("dep.add", "requests", {"name": "requests", "version": "2.32.3",
                                                     "hash": "sha256:" + "b" * 64, "registry": "pypi"}), "ALLOW"),
    "git.merge": (action_input("git.merge", "repo", {"unreconciled_intents": 0}, subject=CONTROLLER), "ALLOW"),
    "deploy": (action_input("deploy", "staging", {}, subject=HUMAN), "DENY"),
    "spend.reserve": (action_input("spend.reserve", "acct", {"amount_usd": 1}), "ALLOW"),
    "memory.write": (action_input("memory.write", "m", {"project_id": PRJ}, subject=MEMORY), "ALLOW"),
    "cred.issue": (action_input("cred.issue", "c", {"scope": "git-read"}, subject=BROKER), "ALLOW"),
    "model.call": (action_input("model.call", "m", {"model": "claude-haiku-5-5"}, data_classes=["SOURCE_CODE"]), "ALLOW"),
    "approval.grant": (action_input("approval.grant", "apr", {"kind": "SPEC"}, subject=HUMAN), "ALLOW"),
    "waiver.grant": (action_input("waiver.grant", "w", {}, subject=HUMAN), "DENY"),
    "policy.change": (action_input("policy.change", "bundle", {}, subject=HUMAN), "ASK"),
    "proposal.commit": (action_input("proposal.commit", "p", {"kind": "merge.request"}), "ALLOW"),
    "api.call": (action_input("api.call", "getProject", {"operation_id": "getProject"}, subject=HUMAN), "ALLOW"),
}


def test_k6_action_list_is_complete():
    enum = k5().schema("policy/decision-input.schema.json")["properties"]["action"]["properties"]["type"]["enum"]
    assert sorted(enum) == sorted(K6_ACTIONS)


@pytest.mark.parametrize("atype", sorted(K6_ACTIONS))
def test_at_fr_pol_01_decision_logged_before_every_execution(base_registry, atype):
    store = InMemoryStateStore()
    pep = PolicyEnforcementPoint(PolicyEngine(base_registry, store))
    inp, outcome = K6_ACTIONS[atype]
    seen = []

    def execute(action):
        logged = decisions(store)            # the decision must already be durable when execution starts
        seen.append((action, logged))
        return "done"

    if outcome == "ALLOW":
        assert pep.enforce(inp, execute) == "done"
        (action, logged), = seen
        assert action == inp["action"] and len(logged) == 1 and logged[0]["decision"] == "ALLOW"  # AT-FR-POL-01: POSITIVE allowed-action-executes-after-its-logged-decision
        assert logged[0]["action_type"] == atype
    else:
        with pytest.raises((PolicyDenied, ApprovalRequired, Deferred)):
            pep.enforce(inp, execute)
        assert seen == [] and [d["decision"] for d in decisions(store)] == [outcome]  # AT-FR-POL-01: NEGATIVE refused-action-logged-and-never-executed


def test_at_fr_pol_02_every_outcome_logged_with_all_fields(base_registry):
    store = InMemoryStateStore()
    eng = PolicyEngine(base_registry, store)
    cases = {
        "ALLOW": action_input("tool.call", "read_file", {"path": "x"}),
        "DENY": action_input("net.egress", "example.com", {"host": "example.com", "port": 443}),
        "MODIFY": action_input("tool.call", "shell", {"argv": ["pytest"], "network": "host"}),
        "ASK": action_input("dep.add", "r", {"name": "r", "version": "1.0", "hash": "sha256:" + "c" * 64,
                                             "registry": "pypi"}, risk="HIGH"),
        "DEFER": action_input("git.merge", "repo", {"unreconciled_intents": 2}, subject=CONTROLLER),
    }
    validator = k5().validator("policy/decision.schema.json")
    for want, inp in cases.items():
        d = eng.decide(inp)
        assert d["decision"] == want, (want, d)  # AT-FR-POL-02: POSITIVE every-outcome-type-decided
        assert not list(validator.iter_errors(d))
        assert d["bundle"] == base_registry.active()[0].ref()
        assert d["params_digest"] == inp["action"]["params_digest"]
    logged = decisions(store)
    assert [x["decision"] for x in logged] == list(cases)
    for x in logged:
        assert LOG_FIELDS <= set(x) and x["bundle_digest"] == base_registry.active()[0].digest  # AT-FR-POL-02: POSITIVE every-outcome-logged-with-all-fields
        assert x["latency_ms"] >= 0 and x["input_digest"].startswith("sha256:")
    mod = eng.decide(cases["MODIFY"])
    assert mod["modified_action"]["params"]["network"] == "none"
    assert mod["modified_action"]["params_digest"] == record_digest(mod["modified_action"]["params"])
    assert mod["modified_action"]["params_digest"] != mod["params_digest"]


@pytest.mark.parametrize("bad", [
    {"decision": "ASK"},                                                      # ASK without its approval request
    {"decision": "MODIFY"},                                                   # MODIFY without the modified action
    {"decision": "DEFER"},
    {"decision": "ALLOW", "ask": {"approval_kind": "ASK", "required_role": "owner", "expires_in_s": 5}},
    {"decision": "DENY", "defer": {"until_condition": "x", "recheck_after_s": 1}},
])
def test_at_fr_pol_02_schema_rejects_payload_violations(base_registry, bad):
    d = {"decision_id": "pol_01J00000000000000000000000", "reasons": ["r"], "params_digest": "sha256:" + "0" * 64,
         "bundle": {"version": "v", "digest": "sha256:" + "0" * 64}, **bad}
    assert list(k5().validator("policy/decision.schema.json").iter_errors(d))  # AT-FR-POL-02: NEGATIVE payload-violation-rejected-by-k6-schema
    # and an engine whose decision point returns such a decision turns it into DENY fail_closed
    store = InMemoryStateStore()
    eng = PolicyEngine(base_registry, store)
    server = base_registry.active()[1]
    orig = server.query
    server.query = lambda inp, timeout_s=None: {**{"reasons": ["x"], "obligations": []}, **bad}
    try:
        out = eng.decide(action_input("tool.call", "read_file", {"path": "x"}))
    finally:
        server.query = orig
    assert out["decision"] == "DENY" and out["reasons"][0] == "fail_closed"  # AT-FR-POL-02: NEGATIVE engine-turns-payload-violation-into-deny
    assert decisions(store)[-1]["decision"] == "DENY"


# ------------------------------------------------------------------------------------------- AT-FR-POL-03 chaos
def _allowed():
    return action_input("tool.call", "read_file", {"path": "x"})


def test_chaos_pdp_down(base_registry):
    """Proves AT-FR-POL-03 (PDP down): a killed decision point answers DENY fail_closed and the logged decision carries that reason."""
    store = InMemoryStateStore()
    eng = PolicyEngine(base_registry, store)
    assert eng.decide(_allowed())["decision"] == "ALLOW"  # AT-FR-POL-03: POSITIVE healthy-decision-point-allows
    base_registry.active()[1]._proc.kill()
    base_registry.active()[1]._proc.wait()
    d = eng.decide(_allowed())
    assert d["decision"] == "DENY" and d["reasons"][0] == "fail_closed"  # AT-FR-POL-03: NEGATIVE pdp-down-denies-fail-closed
    assert decisions(store)[-1]["reasons"][0] == "fail_closed"  # AT-FR-POL-03: NEGATIVE pdp-down-reason-logged


class _Blackhole:
    """A TCP listener that accepts and never answers (a hung decision point), or answers garbage."""
    def __init__(self, reply: bytes | None = None):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.reply, self.conns = reply, []
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            self.conns.append(c)
            if self.reply is not None:
                c.recv(65536)
                c.sendall(self.reply)
                c.close()


@pytest.mark.parametrize("reply", [None, b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n",
                                   b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n{bad}",
                                   b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}"],
                         ids=["slow", "error", "corrupt", "no-result"])
def test_chaos_pdp_slow_error_corrupt(base_registry, reply):
    """Proves AT-FR-POL-03 (PDP slow, erroring, corrupt or empty answer): DENY fail_closed within the deadline and the logged decision carries that reason."""
    store = InMemoryStateStore()
    eng = PolicyEngine(base_registry, store)
    server = base_registry.active()[1]
    hole = _Blackhole(reply)
    server.port, server._local.conn = hole.port, None
    t = time.monotonic()
    d = eng.decide(_allowed())
    elapsed = time.monotonic() - t
    assert d["decision"] == "DENY" and d["reasons"][0] == "fail_closed", d  # AT-FR-POL-03: NEGATIVE pdp-slow-erroring-or-corrupt-denies-fail-closed
    assert elapsed < 1.0                                    # the 250 ms deadline holds; no hang
    assert decisions(store)[-1]["reasons"][0] == "fail_closed"  # AT-FR-POL-03: NEGATIVE pdp-slow-erroring-or-corrupt-reason-logged


def test_chaos_corrupt_bundle_and_no_bundle(policy_trust, signed_base, tmp_path):
    """Proves AT-FR-POL-03 (corrupt bundle, unverifiable signature, no bundle): the tampered bundle is refused at load and every decision is DENY fail_closed/no_verified_bundle, logged."""
    import shutil
    b = tmp_path / "b"
    shutil.copytree(signed_base, b)
    (b / "policy" / "network.rego").write_text((b / "policy" / "network.rego").read_text() + "\n# tampered\n")
    reg = PolicyBundleRegistry(policy_trust)
    try:
        with pytest.raises(Exception):
            reg.load(b)
        store = InMemoryStateStore()
        d = PolicyEngine(reg, store).decide(_allowed())
        assert d["decision"] == "DENY" and d["reasons"] == ["fail_closed", "no_verified_bundle"]  # AT-FR-POL-03: NEGATIVE corrupt-or-missing-bundle-denies-fail-closed
        assert decisions(store)[-1]["decision"] == "DENY"  # AT-FR-POL-03: NEGATIVE corrupt-bundle-deny-logged
    finally:
        reg.close()


# ------------------------------------------------------------------------------------------- input and log integrity
def test_invalid_input_and_digest_mismatch_denied(base_registry):
    store = InMemoryStateStore()
    eng = PolicyEngine(base_registry, store)
    inp = _allowed()
    inp["action"]["params"]["path"] = "/etc/passwd"           # params changed after the digest was computed
    d = eng.decide(inp)
    assert d["decision"] == "DENY" and d["reasons"] == ["params_digest_mismatch"]
    bad = _allowed()
    del bad["subject"]["fencing_token"]                       # agent subject without its lease (K6 conditional)
    assert eng.decide(bad)["reasons"] == ["fail_closed", "invalid_input"]
    assert [x["decision"] for x in decisions(store)] == ["DENY", "DENY"]


def test_no_project_means_no_log_and_no_execution(base_registry):
    pep = PolicyEnforcementPoint(PolicyEngine(base_registry, InMemoryStateStore()))
    inp = _allowed()
    del inp["project"]
    ran = []
    with pytest.raises(Unavailable):
        pep.enforce(inp, lambda a: ran.append(a))
    assert ran == []


def test_log_failure_prevents_execution(base_registry, tmp_path):
    class Broken(InMemoryStateStore):
        def transaction(self):
            raise OSError("disk gone")
    pep = PolicyEnforcementPoint(PolicyEngine(base_registry, Broken()))
    ran = []
    with pytest.raises(Unavailable):
        pep.enforce(_allowed(), lambda a: ran.append(a))
    assert ran == []


def test_caller_cannot_hide_prior_denials_and_retry_after_deny(base_registry, tmp_path):
    path = tmp_path / "state.db"
    store = SqliteStateStore(str(path))
    eng = PolicyEngine(base_registry, store)
    inp = action_input("net.egress", "example.com", {"host": "example.com", "port": 443})
    assert eng.decide(inp)["reasons"] == ["egress_not_allowlisted"]
    again = eng.decide(inp)                                    # history says 0; the engine knows better
    assert again["reasons"] == ["retry_after_deny"]
    store.close()
    store2 = SqliteStateStore(str(path))                   # index rebuilt from the durable log after a restart
    eng2 = PolicyEngine(base_registry, store2)
    assert eng2.decide(inp)["reasons"] == ["retry_after_deny"]
    assert eng2.run_denials(RUN) == 3
    other = action_input("net.egress", "example.com", {"host": "example.com", "port": 8443})
    assert eng2.decide(other)["reasons"] == ["egress_not_allowlisted"]    # different params: decided normally
    store2.close()


def test_secrets_redacted_in_decision_log(base_registry):
    store = InMemoryStateStore()
    eng = PolicyEngine(base_registry, store)
    eng.decide(action_input("tool.call", "shell", {"argv": ["echo", "hi"], "env": {"API_KEY": "sk-live-abcdefghijklmnopqrstu"},
                                                   "note": "token ghp_abcdefghijklmnopqrstuvwxyz0123"}))
    text = repr(store.iter_events and [e.as_dict() for e in store.iter_events()])
    assert "sk-live-abcdefghijklmnopqrstu" not in text and "ghp_abcdefghijklmnopqrstuvwxyz0123" not in text


def test_risk_hint_only_tightens(base_registry):
    store = InMemoryStateStore()
    loosen = PolicyEngine(base_registry, store, risk_hint=lambda i: {"decision": "ALLOW", "reasons": ["llm"]})
    assert loosen.decide(action_input("net.egress", "e.com", {"host": "e.com", "port": 1}))["decision"] == "DENY"
    tighten = PolicyEngine(base_registry, store, risk_hint=lambda i: {"decision": "DENY", "reasons": ["llm_injection"]})
    d = tighten.decide(action_input("tool.call", "read_file", {"path": "q"}))
    assert d["decision"] == "DENY" and d["reasons"][0] == "risk_hint"
    broken = PolicyEngine(base_registry, store, risk_hint=lambda i: 1 / 0)
    assert broken.decide(action_input("tool.call", "read_file", {"path": "z"}))["decision"] == "ALLOW"


def test_modify_executes_only_the_modified_action(base_registry):
    pep = PolicyEnforcementPoint(PolicyEngine(base_registry, InMemoryStateStore()))
    got = pep.enforce(action_input("tool.call", "shell", {"argv": ["pytest"], "network": "host"}), lambda a: a)
    assert got["params"]["network"] == "none" and got["params_digest"] == record_digest(got["params"])


# ------------------------------------------------------------------------------------------- NFR-PF-01 latency
def test_nfr_pf_01_latency_p95_under_50ms(base_registry, tmp_path):
    store = SqliteStateStore(str(tmp_path / "lat.db"))
    eng = PolicyEngine(base_registry, store)
    inputs = [inp for inp, _ in K6_ACTIONS.values()]
    lat = []
    for i in range(420):
        inp = dict(inputs[i % len(inputs)])
        inp["action"] = dict(inp["action"], params=dict(inp["action"]["params"], n=i))
        inp["action"]["params_digest"] = record_digest(inp["action"]["params"])
        t = time.perf_counter()
        eng.decide(inp)
        lat.append((time.perf_counter() - t) * 1000)
    lat.sort()
    p95, p99 = lat[int(len(lat) * 0.95)], lat[int(len(lat) * 0.99)]
    print(f"policy decision latency over {len(lat)} decisions (SQLite log): p50 {lat[len(lat)//2]:.2f} ms, "
          f"p95 {p95:.2f} ms, p99 {p99:.2f} ms")
    assert p95 < 50 and p99 < 250
    store.close()
