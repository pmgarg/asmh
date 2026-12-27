"""S1.5.4: model gateway with provider per data class, private-model route, redaction and budget reservation
(NFR-SE-05, NFR-PR-06, FR-MR-01; AT-NFR-SE-05, AT-NFR-PR-06). Aggregate budget binding per owner review item 7."""
from __future__ import annotations

import json

import pytest

from asmh.core.interfaces import PolicyDenied, ValidationError
from asmh.security.api import RESERVATION_TRIAL
from asmh.security.gateway import GatewayConfig, Price
from asmh.security import model_routes
from tests.dev.provider_shapes import message_json
from asmh.security.model_routes import (ModelRoute, RoutedGateway, RunRequirements, choose_route, redact_request,
                                        reservation_cover)

RUN = "https://github.com/pmgarg/asmh/actions/runs/1"
PUBLIC = ModelRoute("public", GatewayConfig("api.anthropic.com", {"claude-haiku-5-5": Price(1.0, 5.0)}, 1.0,
                                            lambda: "k"),
                    frozenset({"SOURCE_CODE", "SPEC", "PROMPT_TRACE", "TEST_DATA", "PROJECT_MEMORY"}), "US", True, 30)
PRIVATE = ModelRoute("private", GatewayConfig("models.internal.example", {"local-coder-1": Price(0.1, 0.1)}, 1.0,
                                              lambda: "k"),
                     frozenset({"SOURCE_CODE", "SPEC", "CUSTOMER_DATA", "TEST_DATA"}), "EU", True, 0, private=True)
LEDGER = {"cap_usd": 75, "entries": [{"run": RUN, "purpose": "t", "workstream": "B", "reserved_usd": 2.0,
                                      "usd": None}]}


# checkpoint 24 review CP23-06 residual: every paid composition now needs a current $0 replay gate pass; these tests
# exercise the layers below that gate with recording fakes (conftest.replay_gate_stand_in; the gate's own tests:
# test_cp25_paid_composition_gate.py, test_cp24_replay_authority.py, test_cp22d_replay_gate.py)
pytestmark = pytest.mark.usefixtures("replay_gate_stand_in")


class Upstream:
    """A scripted model: declares itself unpaid (cold review 2 N2-09)."""
    paid = False

    def __init__(self):
        self.calls = []

    def __call__(self, path, headers, body):
        self.calls.append((path, headers, body))
        # checkpoint 23 CP22-01 / 25 CP24-02: a protocol-complete Messages answer in the strict shape, naming the
        # request's model (it settles measured)
        return 200, "application/json", message_json(body, {
            "input_tokens": 10, "output_tokens": 5, "cache_creation_input_tokens": 0,
            "cache_read_input_tokens": 0})


class Provider(Upstream):
    """Shaped like a real upstream (tools/pipeline_baseline.py _Upstream): declares nothing, so it is paid."""
    paid = None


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
    """Checkpoint 27 CP26-02 (CR-0025: synthetic/public data only throughout phase 1): the gateway refuses
    CUSTOMER_DATA even on the private route that names it (checkpoint 25 forwarded it there; the name is kept because
    the protected implementation ledger cites this node); the per-class route and its pinned models are unchanged for
    an admitted class only the private route serves (SPEC resident in the EU)."""
    up = {"private": Upstream(), "public": Upstream()}
    with pytest.raises(PolicyDenied, match="CUSTOMER_DATA"):  # AT-NFR-PR-06: NEGATIVE customer-data-refused-on-private-route-in-phase1
        RoutedGateway(RUN, RunRequirements(frozenset({"CUSTOMER_DATA"})), (PUBLIC, PRIVATE), LEDGER, up)
    assert not up["private"].calls and not up["public"].calls
    g = RoutedGateway(RUN, RunRequirements(frozenset({"SPEC"}), residency=frozenset({"EU"})), (PUBLIC, PRIVATE),
                      LEDGER, up)
    assert g.route.name == "private"
    assert g.handle("/v1/messages", {}, req("local-coder-1"))[0] == 200  # AT-NFR-PR-06: POSITIVE class-on-the-route-that-names-it
    assert g.handle("/v1/messages", {}, req("claude-haiku-5-5"))[0] == 403   # the public model is not on this route | AT-NFR-PR-06: NEGATIVE public-model-refused-on-private-route
    assert len(up["private"].calls) == 1 and not up["public"].calls


def test_secrets_and_emails_are_redacted_before_forwarding():
    up = Upstream()
    g = RoutedGateway(RUN, RunRequirements(frozenset({"SOURCE_CODE"})), (PUBLIC,), LEDGER, {"public": up})
    text = "key sk-live-abcdefghijklmnopqrstuv mail jane.doe@acme.io token ghp_" + "a" * 30
    assert g.handle("/v1/messages", {}, req("claude-haiku-5-5", text))[0] == 200
    sent = up.calls[0][2].decode()
    assert "sk-live" not in sent and "jane.doe" not in sent and "ghp_" not in sent and g.redactions == 3
    assert redact_request(b"not json") == (b"not json", 0)


def test_reserved_harness_addresses_pass_and_a_redacted_body_is_not_inflated():
    """cp21 scale preflight: builder@asmh.invalid (every build run's pinned commit command) is no one's mailbox and
    reaches the model unchanged; a body re-serialised after a redaction stays UTF-8 and compact."""
    text = "git -c user.email=builder@asmh.invalid commit; caf\u00e9 \u0141ukasz mail jane.doe@acme.io"
    body = req("claude-haiku-5-5", text)
    out, n = redact_request(body)
    sent = json.loads(out)
    assert n == 1 and "builder@asmh.invalid" in out.decode() and "jane.doe" not in out.decode()
    assert "caf\u00e9 \u0141ukasz" in json.dumps(sent, ensure_ascii=False) and b"\\u00e9" not in out
    assert len(out) <= len(body)
    assert redact_request(req("claude-haiku-5-5", "only builder@asmh.invalid here")) == \
        (req("claude-haiku-5-5", "only builder@asmh.invalid here"), 0)


def test_aggregate_budget_must_cover_the_run_by_the_one_rule(tmp_path):
    """Cold review 2 N2-17: there is no second, weaker cover rule (the construction-time `aggregate_cover` on the
    caller's mapping is gone); a paid route's budget is covered only by reservation_rules.evaluate on the composed
    ledger file, before the first call, and nothing is forwarded otherwise."""
    assert not hasattr(model_routes, "aggregate_cover")
    import asmh.security.api as api
    assert "aggregate_cover" not in api.__all__ and not hasattr(api, "aggregate_cover")
    g, up, _ = _paid(tmp_path, [_real(reserved_usd=2.0)], budget=5.0)
    with pytest.raises(PolicyDenied, match=r"^\[OVER_RESERVATION\]"):
        g.handle("/v1/messages", {}, req("claude-haiku-5-5"))
    for entries, code in (([], "UNKNOWN"), ([_real(usd=0.4)], "CLOSED"), ([_real(), _real()], "LEDGER_LINT")):
        g, up, _ = _paid(tmp_path, entries, budget=0.1)
        with pytest.raises(PolicyDenied, match=rf"^\[{code}\]"):
            g.handle("/v1/messages", {}, req("claude-haiku-5-5"))
        assert not up.calls


def test_inner_budget_still_refuses_beyond_the_run_cap():
    tiny = ModelRoute("public", GatewayConfig("api.anthropic.com", {"claude-haiku-5-5": Price(1.0, 5.0)}, 0.0001,
                                              lambda: "k"), PUBLIC.data_classes, "US", True, 30)
    up = Upstream()
    g = RoutedGateway(RUN, RunRequirements(frozenset({"SPEC"})), (tiny,), LEDGER, {"public": up})
    assert g.handle("/v1/messages", {}, req("claude-haiku-5-5"))[0] == 429 and not up.calls


# ------------------------------------------------------------------------------------- CP20-06 exact reservation
# cold review cp21 P1-1/P1-2: the rules are asmh.security.reservation_rules (shared with tools/model_budget.py), the
# purpose and the ledger file are composed by the caller; tests/dev/test_cp21_reservation_authority.py runs every
# refusal through both the tool and this gateway.
REAL = "reservation:exit-cp17-real-model-trial-90"
PURPOSE = "real-model composed development run (workflow real-model-trial.yml); development evidence"


def _real(**kw):
    return {"run": REAL, "purpose": PURPOSE, "workstream": "A", "reserved_usd": 5.0, "usd": None, **kw}


def _file(entries, cap=69.7):
    return json.dumps({"cap_usd": cap, "cap_decision": "owner card (test)", "entries": entries})


def _paid(tmp_path, entries, run=REAL, budget=1.0, purpose=RESERVATION_TRIAL):
    """A gateway on the real upstream route (no injected transport) whose ledger FILE holds `entries`. The mapping
    passed at construction covers the run, so only the file decides; the forwarding transport is swapped after
    construction for a recorder, so nothing ever leaves the test."""
    path = tmp_path / "model-spend.json"
    path.write_text(_file(entries))
    route = ModelRoute("public", GatewayConfig("api.anthropic.com", {"claude-haiku-5-5": Price(1.0, 5.0)}, budget,
                                               lambda: "k"), PUBLIC.data_classes, "US", True, 30)
    g = RoutedGateway(run, RunRequirements(frozenset({"SOURCE_CODE"})), (route,), {"entries": [_real(run=run)]},
                      ledger_path=path, reservation_purpose=purpose)
    up = Provider()
    g.gateway.transport = up
    return g, up, path


def test_a_paid_route_forwards_only_under_its_exact_open_real_model_reservation(tmp_path):
    g, up, path = _paid(tmp_path, [_real()])
    assert g.paid() and g.handle("/v1/messages", {}, req("claude-haiku-5-5"))[0] == 200 and len(up.calls) == 1
    # the ledger file is re-read before every call: a reservation closed mid-run stops the next call
    path.write_text(_file([_real(usd=0.7)]))
    with pytest.raises(PolicyDenied, match="is closed"):
        g.handle("/v1/messages", {}, req("claude-haiku-5-5"))
    assert len(up.calls) == 1
    # an injected transport that DECLARES itself scripted (paid = False) is not a paid path ...
    s = RoutedGateway(RUN, RunRequirements(frozenset({"SOURCE_CODE"})), (PUBLIC,), LEDGER, {"public": Upstream()},
                      ledger_path=tmp_path / "missing.json")
    assert not s.paid() and s.handle("/v1/messages", {}, req("claude-haiku-5-5"))[0] == 200
    # ... an undeclared one is (cold review 2 N2-09): the reservation is checked and nothing is forwarded without it
    real = Provider()
    s = RoutedGateway(RUN, RunRequirements(frozenset({"SOURCE_CODE"})), (PUBLIC,), LEDGER, {"public": real},
                      ledger_path=tmp_path / "missing.json", reservation_purpose=RESERVATION_TRIAL)
    assert s.paid()
    with pytest.raises(PolicyDenied, match=r"^\[LEDGER\]"):
        s.handle("/v1/messages", {}, req("claude-haiku-5-5"))
    assert not real.calls


@pytest.mark.parametrize("entries, match", [
    ([], r"\[UNKNOWN\].*not in the ledger"),
    ([_real(run=REAL + "x")], r"\[UNKNOWN\]"),
    ([_real(), _real()], r"\[LEDGER_LINT\].*listed twice"),
    ([_real(usd=1.2)], r"\[CLOSED\].*is closed"),
    ([_real(workstream="B")], r"\[PURPOSE\].*workstream"),
    ([_real(purpose="pi plumbing (scripted model, no spend)")], r"\[PURPOSE\].*real-model trial"),
    ([_real(reserved_usd=0.5)], r"\[OVER_RESERVATION\].*exceeds reservation"),
    ([_real(reserved_usd="5")], r"\[LEDGER_LINT\].*reserved_usd"),
])
def test_unknown_closed_duplicated_and_mismatched_reservations_refuse_before_forwarding(tmp_path, entries, match):
    g, up, _ = _paid(tmp_path, entries)
    with pytest.raises(PolicyDenied, match=match):
        g.handle("/v1/messages", {}, req("claude-haiku-5-5"))
    assert not up.calls


def test_an_unreadable_ledger_file_refuses_a_paid_call(tmp_path):
    g, up, path = _paid(tmp_path, [_real()])
    path.write_text("{not json")
    with pytest.raises(PolicyDenied, match="model-spend.json is empty, cut off or not JSON"):
        g.handle("/v1/messages", {}, req("claude-haiku-5-5"))
    path.unlink()
    with pytest.raises(PolicyDenied, match="model-spend.json is not there"):
        g.handle("/v1/messages", {}, req("claude-haiku-5-5"))
    assert not up.calls


def test_a_resume_continues_its_closed_base_without_resetting_the_budget(tmp_path):
    resume = REAL + "-resume-1"
    ok = [_real(usd=2.0, reserved_usd=4.5), _real(run=resume, reserved_usd=2.5)]
    assert reservation_cover({"cap_usd": 69.7, "cap_decision": "t", "entries": ok}, resume, 2.5,
                             RESERVATION_TRIAL) is None
    g, up, _ = _paid(tmp_path, ok, run=resume, budget=2.5)
    assert g.handle("/v1/messages", {}, req("claude-haiku-5-5"))[0] == 200
    for entries, budget, match in (
            ([_real(run=resume)], 1.0, "RESUME_BASE"),                                      # no base
            ([_real(usd=2.0), _real(usd=2.0), _real(run=resume)], 1.0, "listed twice"),     # base twice
            ([_real(), _real(run=resume)], 1.0, "still open"),                              # base not closed
            ([_real(usd=2.0, reserved_usd=4.5), _real(run=resume, reserved_usd=5.0)], 3.0, "RESUME_OVER_TRIAL"),
            ([_real(usd=8.0, reserved_usd=20.0), _real(run=resume, reserved_usd=5.0)], 2.5, "RESUME_OVER_TRIAL"),
            ([_real(usd=None, reserved_usd=4.5), _real(run=resume, usd=1.0)], 1.0, "is closed")):
        with pytest.raises(PolicyDenied, match=match):
            reservation_cover({"cap_usd": 69.7, "cap_decision": "t", "entries": entries}, resume, budget,
                              RESERVATION_TRIAL)
