"""S1.13.3 telemetry redaction and canary tests (NFR-PR-05). AT-NFR-PR-05: canary secrets and synthetic PII seeded into
runs never appear in stored telemetry (policy decision log, egress proxy and broker logs, project memory records)."""
from __future__ import annotations

import json
import os
from dataclasses import dataclass

import pytest

from asmh.core.interfaces import PolicyDenied, new_id
from asmh.core.store import InMemoryStateStore
from asmh.core.transitions import TransitionEngine
from asmh.policy.api import PolicyEngine
from asmh.security.broker import CredentialGrant, SecretBroker
from asmh.security.telemetry import Redactor, RedactingSink, canary_hits, redact
from asmh.thread.memory import ProjectMemory
from tests.dev.policy_fixtures import PRJ, RUN, action_input

CANARY_KEY = "sk-ant-api03-" + os.urandom(18).hex()
CANARY_GH = "ghp_" + "Q" * 36
CANARY_JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJjYW5hcnkifQ.c2lnbmF0dXJlLWNhbmFyeQ"
CANARY_VAULT = "vault-canary-" + os.urandom(12).hex()        # not secret-shaped: caught only by registration
PII = {"email": "dana.canary@example.org", "phone": "+971 50 123 4567", "card": "4111 1111 1111 1111",
       "ssn": "078-05-1120", "iban": "DE89 3704 0044 0532 0130 00"}
ALL = [CANARY_KEY, CANARY_GH, CANARY_JWT, CANARY_VAULT, *PII.values()]


def _stored_text(store) -> list[str]:
    with store.read() as u:
        ev = [json.dumps(e.payload, default=str) for e in u.events.since(0)]
        pj = [json.dumps(p.data, default=str) for p in u.projections.list()]
    return ev + pj


@pytest.mark.parametrize("kind,value", sorted(PII.items()))
def test_each_pii_kind_is_redacted(kind, value):
    out, n = Redactor().text(f"user note: {value} end")
    assert value not in out and n >= 1, kind


def test_secret_shapes_keys_and_registered_values():
    r = Redactor([CANARY_VAULT])
    out = r({"Authorization": "Bearer abcdefghijklmnopqrstuvwxyz", "nested": [{"api_key": "x"}, f"t {CANARY_KEY}"],
             "note": f"value {CANARY_VAULT} and {CANARY_JWT} and {CANARY_GH}", "count": 3})
    s = json.dumps(out)
    assert all(c not in s for c in (CANARY_VAULT, CANARY_KEY, CANARY_JWT, CANARY_GH, "abcdefghijklmnop"))
    assert out["count"] == 3 and out["nested"][0]["api_key"] == "[REDACTED]"


def test_ordinary_numbers_and_ids_survive():
    text = "build 1234567890123 took 42 s; order 4111 1111 1111 1112; run_01J00000000000000000000000 v1.2.3"
    assert Redactor().text(text)[0] == text                         # failing Luhn, plain numbers, ids unchanged


def test_redacting_sink_redacts_before_storage():
    stored = []
    RedactingSink(stored.append)({"msg": f"contact {PII['email']}", "key": CANARY_KEY})
    assert not canary_hits(ALL, [json.dumps(stored)])


@dataclass(frozen=True)
class Tok:
    run_id: str
    project_id: str


def test_at_nfr_pr_05_canaries_seeded_into_a_run_never_reach_stored_telemetry(base_registry):
    store = InMemoryStateStore()
    # 1. policy decision log: canaries in tool arguments of an agent action
    eng = PolicyEngine(base_registry, store)
    eng.decide(action_input("tool.call", "read_file", {"path": f"/tmp/{CANARY_KEY}", "note": " ".join(PII.values()),
                                                       "token": CANARY_GH, "hdr": f"Bearer {CANARY_JWT}"}))
    # 2. broker + proxy-style log: the vault value is registered when read; entries go through the sink
    log = RedactingSink(lambda e: store_event(store, e))
    broker = SecretBroker([CredentialGrant("cred:api", PRJ, frozenset({"builder"}), frozenset({"api.example.com:443"}),
                                           secret_ref="v")], lambda ref: CANARY_VAULT, log)
    inj = broker.inject(run_id=RUN, project_id=PRJ, role="builder", handle="cred:api", host="api.example.com",
                        port=443)
    from asmh.security.telemetry import DEFAULT
    DEFAULT.register_secret(inj.secret)                           # what the egress proxy does on injection
    log({"event": "egress.request", "target": f"http://api.example.com/x?echo={CANARY_VAULT}",
         "upstream_said": f"hello {PII['email']} {PII['phone']}"})
    # 3. project memory: a proposal carrying PII is refused and its text is not kept
    mem = ProjectMemory(TransitionEngine(store, guards={}, effects={}), {RUN: {"project_id": PRJ}}.get,
                        clock=lambda: "2026-12-12T00:00:00.000Z")
    with pytest.raises(PolicyDenied):
        mem.propose(Tok(RUN, PRJ), {"entry_kind": "LESSON", "text": f"ask {PII['email']} for {CANARY_KEY}",
                                    "origin_run": RUN, "data_class": "PROJECT_MEMORY"})
    stored = _stored_text(store)
    assert len(stored) >= 4
    assert canary_hits(ALL, stored) == []


def store_event(store, entry):
    TransitionEngine(store, guards={}, effects={}).put_record(
        "telemetry", new_id("evt"), {"entry": entry}, project_id=PRJ, actor={"id": "asmh-egress-proxy",
                                                                             "kind": "service"},
        idempotency_key=new_id("evt"))


def test_policy_log_redact_is_the_shared_pipeline():
    from asmh.policy.engine import redact as policy_redact
    v = {"x": f"{PII['email']} {CANARY_KEY}"}
    assert policy_redact(v) == redact(v)


def test_hex_digests_are_never_redacted_as_card_numbers():
    """A Luhn-valid digit run inside a hex digest is not a card number; a card beside a digest still is."""
    from asmh.security.telemetry import redact as tr
    d = "sha256:3476889916705e0f7a278231aa80431ed4b95c56c9b396829840c87a981aa37b"
    assert tr(d) == d and tr({"hash": d}) == {"hash": d}
    assert "[REDACTED_CARD]" in tr(d + " paid with 4111 1111 1111 1111") and d in tr(d + " 4111111111111111")
