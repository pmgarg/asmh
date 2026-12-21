"""Checkpoint 25 CP24-04 (AT-NFR-PR-06, S1.5.4; NFR-PR-06 "Production and personal data shall be kept out of prompts
unless a policy explicitly allows the data class for the routed model"; acceptance: "Gateway blocks seeded production
data in prompts").

Every test goes through the REAL composition: a committed build run on the composed control plane (durable SQLite
store, tests/dev/test_integration_flow Platform), the gateway C's PiAdapter port gets from
ControlPlane.model_gateway_for (B's RoutedGateway, choose_route, redact_request, B's ModelGateway), and an OFFLINE
scripted transport per route that records every request it receives (zero recorded requests = no upstream bytes).

Seeded production data: a synthetic customer record (K5 data class CUSTOMER_DATA, the class the frozen design uses for
production and personal data of the product's users) placed in the prompt as the user turn, the system prompt and a
file read the agent returns as a tool result. The policy exception of the SRS is a route that NAMES the class
(ModelRoute.data_classes, the private route); the run's classes are the committed task record's `data_classes` (a
floor) plus the composer's `requirements_of`. Checkpoint 27 CP26-02 (CR-0025, synthetic/public data only throughout
phase 1): in phase 1 CUSTOMER_DATA is refused on every route, the private one included (the class routing is kept and
shown with a class only one route names); every project here is admitted by its owner as a synthetic fixture
(tests/dev/test_cp27_phase1_data_admission.py covers the admission itself).

Trust anchor (what the check trusts, who writes it): the run's data classes = the committed task record in the plane's
state store (written by the control plane's engine only) united with the composition root's `requirements_of`
(deployment code); the route table (deployment code). Probes: ABSENT (no class at all: refused), EMPTY (an empty class
set / an empty list on the task: refused), OLDER COPY (the caller's under-declared class does not lower the committed
task's class), ALTERED WITH ITS METADATA (a non-K5 or malformed class entry on the task: refused, never dropped),
ALTERNATE PATH (the class reaching the prompt through a tool transcript rather than the user turn; a request for the
public model on the private gateway).

Residual (CR draft cp25-CR-DRAFT-NFR-PR-06-content-classification.md): production data that is NOT classified on the
run (a run declared SOURCE_CODE whose agent reads an unclassified production file) and is not personal-data shaped is
not detected by content: the frozen design keeps production data out of prompts by classification at the context
builder and per-class routing at the gateway, and redacts only secret- and personal-data-shaped text.
"""
from __future__ import annotations

import json

import pytest

from asmh.core.api import PolicyDenied, SqliteStateStore, thaw
from asmh.core.store import projection
from asmh.security.api import RunRequirements
from asmh.security.gateway import GatewayConfig, Price
from asmh.security.model_routes import ModelRoute
from tests.dev import test_integration_flow as IF
from tests.dev.test_pi_adapter import LEDGER, LEDGER_RUN

PUBLIC = ModelRoute("public", GatewayConfig("models.public.invalid", {"claude-haiku-5-5": Price(1.0, 5.0)}, 1.0,
                                            lambda: "not-a-key"),
                    frozenset({"SOURCE_CODE", "SPEC", "PROMPT_TRACE", "TEST_DATA", "PROJECT_MEMORY"}), "US", True, 30)
PRIVATE = ModelRoute("private", GatewayConfig("models.private.invalid", {"local-coder-1": Price(0.1, 0.1)}, 1.0,
                                              lambda: "not-a-key"),
                     frozenset({"SOURCE_CODE", "SPEC", "PROMPT_TRACE", "TEST_DATA", "CUSTOMER_DATA"}), "EU", True, 0,
                     private=True)

# the seeded production record (synthetic; the marker never occurs in any fixture or code)
MARKER = "CUST-PROD-7731-SEEDED"
RECORD = {"customer_id": MARKER, "name": "Synthetic Customer", "email": "olga.synthetic@customer-mail.example",
          "phone": "+44 20 7946 0958", "card": "4111 1111 1111 1111", "iban": "DE89370400440532013000",
          "balance_eur": "1203.55"}
SEEDED = json.dumps(RECORD)
PII = (RECORD["email"], RECORD["phone"], "4111 1111 1111 1111", RECORD["iban"])


class Offline:
    """An offline scripted transport: records every request (path, headers, body bytes); never reaches a network."""
    paid = False

    def __init__(self):
        self.requests: list[tuple[str, dict, bytes]] = []

    def __call__(self, path, headers, body):
        self.requests.append((path, dict(headers), bytes(body)))
        return 200, "application/json", json.dumps({
            "type": "message", "stop_reason": "end_turn", "content": [{"type": "text", "text": "ok"}],
            "usage": {"input_tokens": 10, "output_tokens": 5, "cache_creation_input_tokens": 0,
                      "cache_read_input_tokens": 0}}).encode()


def _plane(tmp_path):
    tmp_path.mkdir(parents=True, exist_ok=True)
    ws = IF._workspace(tmp_path)
    p = IF.Platform(SqliteStateStore(tmp_path / "state.db"), workspace_of=lambda run: ws)
    _, impl = IF.to_implementation(p, budget={"tokens": 60000, "cost_usd": 1.0, "wall_seconds": 86400})
    p.tick()
    IF.run_task(p, impl)
    return p, impl, p.proj("task", impl).data["current_run_id"]


def _classify_task(p, task_id, classes):
    """The committed task record carries its data classes (K5 field read by ControlPlane._run_model_terms)."""
    with p.store.transaction() as u:
        t = u.projections.get("task", task_id)
        data = {**thaw(t.data), "data_classes": classes}
        u.projections.put(projection("task", task_id, t.state, t.version, data, t.last_seq))


def _gateway_for(p, routes, ups, declared):
    return p.cp.model_gateway_for(ledger_run=LEDGER_RUN, ledger=LEDGER, routes=routes,
                                  transports={r.name: ups[r.name] for r in routes},
                                  requirements_of=lambda req: declared)


def _body(model, *, user=SEEDED, system=None, tool_text=None):
    messages: list[dict] = [{"role": "user", "content": [{"type": "text", "text": f"Fix the invoice bug. {user}"}]}]
    if tool_text is not None:                # the agent read a file through a tool; its content returns as a result
        messages += [{"role": "assistant", "content": [{"type": "tool_use", "id": "toolu_1", "name": "read_file",
                                                         "input": {"path": "data/customers.json"}}]},
                     {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_1",
                                                   "content": [{"type": "text", "text": tool_text}]}]}]
    body = {"model": model, "max_tokens": 64, "messages": messages}
    if system is not None:
        body["system"] = system
    return json.dumps(body).encode()


def _no_upstream_bytes(ups):
    return all(not u.requests for u in ups.values())


# ------------------------------------------------------------------------------------------ seeded production data
def test_seeded_production_data_to_a_public_route_is_refused_with_no_upstream_bytes(tmp_path):
    """The run's committed task is classified CUSTOMER_DATA and its prompt carries the seeded production record; the
    only route is public: the composed gateway refuses (PolicyDenied) and the offline transport records zero requests.
    OLDER COPY probe: the composer under-declares SOURCE_CODE; the committed class is the floor."""
    p, task, run = _plane(tmp_path)
    _classify_task(p, task, ["CUSTOMER_DATA"])
    ups = {"public": Offline()}
    gateway_for = _gateway_for(p, (PUBLIC,), ups, RunRequirements(frozenset({"SOURCE_CODE"})))
    with pytest.raises(PolicyDenied, match="CUSTOMER_DATA"):  # AT-NFR-PR-06: NEGATIVE seeded-production-data-to-public-route-refused
        gw = gateway_for({"run_id": run})
        gw.handle("/v1/messages", {}, _body("claude-haiku-5-5"))
    assert _no_upstream_bytes(ups)


def test_private_route_naming_customer_data_receives_nothing_in_phase1(tmp_path):
    """Checkpoint 27 CP26-02 (CR-0025: synthetic/public data only throughout phase 1). Checkpoint 25 asserted the SRS
    policy exception here (the private route naming CUSTOMER_DATA received the seeded record); in phase 1 the class is
    refused on EVERY route, the private one included, whatever the data protection status: refused, zero requests.
    The per-class routing itself is kept (next test)."""
    p, task, run = _plane(tmp_path)
    _classify_task(p, task, ["CUSTOMER_DATA"])
    ups = {"public": Offline(), "private": Offline()}
    with pytest.raises(PolicyDenied, match="CUSTOMER_DATA"):  # AT-NFR-PR-06: NEGATIVE seeded-data-refused-on-private-route-in-phase1
        gw = _gateway_for(p, (PUBLIC, PRIVATE), ups, RunRequirements(frozenset({"SOURCE_CODE"})))({"run_id": run})
        gw.handle("/v1/messages", {}, _body("local-coder-1"))
    assert _no_upstream_bytes(ups)


def test_a_class_is_forwarded_only_to_the_route_that_names_it(tmp_path):
    """CR-0025 classification routing, kept: a run classified PROJECT_MEMORY (named by the public route only) on a
    plane whose private route is configured first: forwarded to the public route only, and a request for the private
    route's model on this run's gateway is refused before forwarding."""
    p, task, run = _plane(tmp_path)
    _classify_task(p, task, ["PROJECT_MEMORY"])
    ups = {"public": Offline(), "private": Offline()}
    gw = _gateway_for(p, (PRIVATE, PUBLIC), ups, RunRequirements(frozenset({"SOURCE_CODE"})))({"run_id": run})
    assert gw.route.name == "public"
    st, _ct, _out = gw.handle("/v1/messages", {}, _body("claude-haiku-5-5", user="summarise the notes"))
    assert st == 200 and len(ups["public"].requests) == 1 and not ups["private"].requests  # AT-NFR-PR-06: POSITIVE class-forwarded-only-to-route-naming-it
    assert gw.handle("/v1/messages", {}, _body("local-coder-1"))[0] == 403    # ALTERNATE PATH: the other route's model
    assert len(ups["public"].requests) == 1 and not ups["private"].requests


def test_seeded_production_data_in_a_tool_transcript_follows_the_run_class(tmp_path):
    """ALTERNATE PATH: the seeded record arrives through a file read returned as a tool result (and in the system
    prompt), not in the user turn. Public only: refused, zero requests. With the private route that names the class:
    refused as well in phase 1 (checkpoint 27 CP26-02; checkpoint 25 forwarded it there), zero requests."""
    p, task, run = _plane(tmp_path)
    _classify_task(p, task, ["SOURCE_CODE", "CUSTOMER_DATA"])
    ups = {"public": Offline()}
    with pytest.raises(PolicyDenied):  # AT-NFR-PR-06: NEGATIVE seeded-data-in-tool-transcript-refused-on-public-route
        _gateway_for(p, (PUBLIC,), ups, RunRequirements(frozenset({"SOURCE_CODE"})))({"run_id": run}).handle(
            "/v1/messages", {}, _body("claude-haiku-5-5", user="", system=f"ctx {SEEDED}", tool_text=SEEDED))
    assert _no_upstream_bytes(ups)
    ups = {"public": Offline(), "private": Offline()}
    with pytest.raises(PolicyDenied, match="CUSTOMER_DATA"):  # AT-NFR-PR-06: NEGATIVE tool-transcript-data-refused-on-private-route-in-phase1
        _gateway_for(p, (PUBLIC, PRIVATE), ups, RunRequirements(frozenset({"SOURCE_CODE"})))({"run_id": run}).handle(
            "/v1/messages", {}, _body("local-coder-1", user="", tool_text=SEEDED))
    assert _no_upstream_bytes(ups)


# ------------------------------------------------------------------------------------------ missing / incorrect class
@pytest.mark.parametrize("declared", [RunRequirements(frozenset()), None])
def test_missing_data_class_is_refused_fail_closed(tmp_path, declared):
    """ABSENT / EMPTY probes: the task records no data class and the composer declares none (an empty set, or no
    requirements at all). Nothing says what the prompt carries, so no route may receive it: refused (PolicyDenied),
    zero requests. Pre-fix: choose_route treated the empty set as covered by the first (public) route and forwarded
    the seeded record; `None` crashed with AttributeError instead of a policy refusal."""
    p, _task, run = _plane(tmp_path)
    ups = {"public": Offline(), "private": Offline()}
    with pytest.raises(PolicyDenied):  # AT-NFR-PR-06: NEGATIVE missing-data-class-refused
        gw = _gateway_for(p, (PUBLIC, PRIVATE), ups, declared)({"run_id": run})
        gw.handle("/v1/messages", {}, _body("claude-haiku-5-5"))
    assert _no_upstream_bytes(ups)


@pytest.mark.parametrize("recorded", [[], [None], ["CUSTOMER_DATA", 7], [{"class": "CUSTOMER_DATA"}],
                                      "CUSTOMER_DATA", ["customer_data"], ["PRODUCTION"]])
def test_incorrect_or_malformed_committed_class_is_refused_never_dropped(tmp_path, recorded):
    """ALTERED WITH ITS METADATA / EMPTY: the committed task's data_classes is malformed (an empty list, a non-string
    entry, a bare string, a lower-case or non-K5 name). The composer declares SOURCE_CODE (public route allowed). The
    gateway must refuse: a class it cannot read is never silently dropped (pre-fix: non-string entries were skipped
    and an empty list ignored, so the run went to the public route with the seeded record)."""
    p, task, run = _plane(tmp_path)
    _classify_task(p, task, recorded)
    ups = {"public": Offline(), "private": Offline()}
    with pytest.raises(PolicyDenied):  # AT-NFR-PR-06: NEGATIVE malformed-committed-class-refused
        gw = _gateway_for(p, (PUBLIC, PRIVATE), ups, RunRequirements(frozenset({"SOURCE_CODE"})))({"run_id": run})
        gw.handle("/v1/messages", {}, _body("claude-haiku-5-5"))
    assert _no_upstream_bytes(ups)


def test_a_declared_non_k5_class_is_refused(tmp_path):
    """An incorrect class declared by the composer ("PRODUCTION", not a K5 class): refused, zero requests."""
    p, _task, run = _plane(tmp_path)
    ups = {"public": Offline(), "private": Offline()}
    with pytest.raises(PolicyDenied):  # AT-NFR-PR-06: NEGATIVE non-k5-declared-class-refused
        _gateway_for(p, (PUBLIC, PRIVATE), ups, RunRequirements(frozenset({"SOURCE_CODE", "PRODUCTION"})))(
            {"run_id": run})
    assert _no_upstream_bytes(ups)


# ------------------------------------------------------------------------------------------ personal data
def test_personal_data_is_kept_out_of_a_public_prompt_in_every_position(tmp_path):
    """A SOURCE_CODE run on the public route whose prompt carries the seeded record's personal data (e-mail, phone,
    payment card, IBAN) in the user turn, the system prompt and a tool transcript: the request is forwarded with
    none of them (S1.5.4 redaction at the gateway), and the record's non-personal fields remain."""
    p, task, run = _plane(tmp_path)
    _classify_task(p, task, ["SOURCE_CODE"])
    ups = {"public": Offline()}
    gw = _gateway_for(p, (PUBLIC,), ups, RunRequirements(frozenset({"SOURCE_CODE"})))({"run_id": run})
    st, _c, _o = gw.handle("/v1/messages", {}, _body("claude-haiku-5-5", system=SEEDED, tool_text=SEEDED))
    assert st == 200 and len(ups["public"].requests) == 1
    sent = ups["public"].requests[0][2].decode()
    for value in PII:
        assert value not in sent, value  # AT-NFR-PR-06: NEGATIVE personal-data-removed-from-public-prompt
    assert "4111111111111111" not in sent.replace(" ", "")
    assert gw.redactions >= 3 * len(PII)                     # every occurrence in every position
    assert MARKER in sent                                    # only personal data shapes are redacted; AT-NFR-PR-06: POSITIVE non-personal-fields-still-forwarded
