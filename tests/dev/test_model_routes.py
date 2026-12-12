"""S1.5.4: model gateway with provider per data class, private-model route, redaction and budget reservation
(NFR-SE-05, NFR-PR-06, FR-MR-01; AT-NFR-SE-05, AT-NFR-PR-06). Aggregate budget binding per owner review item 7."""
from __future__ import annotations

import json

import pytest

from asmh.core.interfaces import PolicyDenied, ValidationError
from asmh.security.gateway import GatewayConfig, Price
from asmh.security.model_routes import (ModelRoute, RoutedGateway, RunRequirements, aggregate_cover, choose_route,
                                        redact_request)

RUN = "https://github.com/pmgarg/asmh/actions/runs/1"
PUBLIC = ModelRoute("public", GatewayConfig("api.anthropic.com", {"claude-haiku-5-5": Price(1.0, 5.0)}, 1.0,
                                            lambda: "k"),
                    frozenset({"SOURCE_CODE", "SPEC", "PROMPT_TRACE", "TEST_DATA", "PROJECT_MEMORY"}), "US", True, 30)
PRIVATE = ModelRoute("private", GatewayConfig("models.internal.example", {"local-coder-1": Price(0.1, 0.1)}, 1.0,
                                              lambda: "k"),
                     frozenset({"SOURCE_CODE", "SPEC", "CUSTOMER_DATA", "TEST_DATA"}), "EU", True, 0, private=True)
LEDGER = {"cap_usd": 75, "entries": [{"run": RUN, "purpose": "t", "workstream": "B", "reserved_usd": 2.0,
                                      "usd": None}]}


class Upstream:
    def __init__(self):
        self.calls = []

    def __call__(self, path, headers, body):
        self.calls.append((path, headers, body))
        return 200, "application/json", json.dumps({"usage": {"input_tokens": 10, "output_tokens": 5}}).encode()


def req(model, text="hello"):
    return json.dumps({"model": model, "max_tokens": 100, "messages": [{"role": "user", "content": text}]}).encode()


def test_at_nfr_se_05_route_per_data_class_and_private_route():
    assert choose_route((PUBLIC, PRIVATE), RunRequirements(frozenset({"SOURCE_CODE"}))).name == "public"
    assert choose_route((PUBLIC, PRIVATE), RunRequirements(frozenset({"SOURCE_CODE", "CUSTOMER_DATA"}))).name \
        == "private"
    assert choose_route((PUBLIC, PRIVATE), RunRequirements(frozenset({"SPEC"}), residency=frozenset({"EU"}))).name \
        == "private"
    for bad in ({"SECRET"}, {"EVIDENCE_AUDIT"}, {"CUSTOMER_DATA", "PROJECT_MEMORY"}):
        with pytest.raises(PolicyDenied):
            choose_route((PUBLIC, PRIVATE), RunRequirements(frozenset(bad)))
    with pytest.raises(PolicyDenied):                                   # retention above the run's limit
        choose_route((PUBLIC,), RunRequirements(frozenset({"SPEC"}), max_retention_days=7))
    with pytest.raises(ValidationError):
        ModelRoute("x", PUBLIC.gateway, frozenset({"SECRET"}), "US", True, 0)


def test_at_nfr_pr_06_customer_data_goes_only_to_the_private_route_and_pinned_models():
    up = {"private": Upstream(), "public": Upstream()}
    g = RoutedGateway(RUN, RunRequirements(frozenset({"CUSTOMER_DATA"})), (PUBLIC, PRIVATE), LEDGER, up)
    assert g.handle("/v1/messages", {}, req("local-coder-1"))[0] == 200
    assert g.handle("/v1/messages", {}, req("claude-haiku-5-5"))[0] == 403   # the public model is not on this route
    assert len(up["private"].calls) == 1 and not up["public"].calls


def test_secrets_and_emails_are_redacted_before_forwarding():
    up = Upstream()
    g = RoutedGateway(RUN, RunRequirements(frozenset({"SOURCE_CODE"})), (PUBLIC,), LEDGER, {"public": up})
    text = "key sk-live-abcdefghijklmnopqrstuv mail jane.doe@example.com token ghp_" + "a" * 30
    assert g.handle("/v1/messages", {}, req("claude-haiku-5-5", text))[0] == 200
    sent = up.calls[0][2].decode()
    assert "sk-live" not in sent and "jane.doe" not in sent and "ghp_" not in sent and g.redactions == 3
    assert redact_request(b"not json") == (b"not json", 0)


def test_aggregate_budget_must_cover_the_run():
    aggregate_cover(LEDGER, RUN, 2.0)
    for ledger, budget in ((LEDGER, 2.5), ({"entries": []}, 0.1),
                           ({"entries": [{**LEDGER["entries"][0], "usd": 0.4}]}, 0.1),
                           ({"entries": [LEDGER["entries"][0], LEDGER["entries"][0]]}, 0.1)):
        with pytest.raises(PolicyDenied):
            aggregate_cover(ledger, RUN, budget)
    big = ModelRoute("public", GatewayConfig("api.anthropic.com", {"claude-haiku-5-5": Price(1.0, 5.0)}, 5.0,
                                             lambda: "k"), PUBLIC.data_classes, "US", True, 30)
    with pytest.raises(PolicyDenied, match="exceeds its aggregate reservation"):
        RoutedGateway(RUN, RunRequirements(frozenset({"SPEC"})), (big,), LEDGER)


def test_inner_budget_still_refuses_beyond_the_run_cap():
    tiny = ModelRoute("public", GatewayConfig("api.anthropic.com", {"claude-haiku-5-5": Price(1.0, 5.0)}, 0.0001,
                                              lambda: "k"), PUBLIC.data_classes, "US", True, 30)
    up = Upstream()
    g = RoutedGateway(RUN, RunRequirements(frozenset({"SPEC"})), (tiny,), LEDGER, {"public": up})
    assert g.handle("/v1/messages", {}, req("claude-haiku-5-5"))[0] == 429 and not up.calls
