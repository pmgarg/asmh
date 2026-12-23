"""S1.17.3 AI governance profile and router enforcement (FR-POL-12). AT-FR-POL-12: an uninventoried model is refused;
a model change triggers requalification before use."""
from __future__ import annotations

import copy

import pytest

from asmh.core.interfaces import NotFound, PolicyDenied, ValidationError, new_id
from asmh.core.store import InMemoryStateStore
from asmh.core.transitions import TransitionEngine
from asmh.security.ai_governance import PROFILE_ELEMENTS, ModelInventory, validate_profile
from asmh.security.model_routes import RoutedGateway, RunRequirements
from tests.dev.test_model_routes import LEDGER, PUBLIC, RUN, Upstream, req

PRJ = new_id("prj")
OWNER = {"id": "olivia", "kind": "human"}
AT = "2026-12-12T00:00:00.000Z"
PROFILE = {e: {"owner": OWNER, "document": f"governance/ai/{e}.md"} for e in PROFILE_ELEMENTS}
PROFILE["acceptable_use"]["per_risk_class"] = {"LOW": "any", "MEDIUM": "human review", "HIGH": "two-party review"}


@pytest.fixture
def inv():
    i = ModelInventory(TransitionEngine(InMemoryStateStore(), guards={}, effects={}), PROFILE, project_id=PRJ)
    i.inventory(provider="api.anthropic.com", model_id="claude-haiku-5-5", limitations=["no images in phase 1"],
                risk_classes=["LOW", "MEDIUM"], owner=OWNER, actor=OWNER)
    return i


def gw(inv, version="2026-10-01", risk="LOW"):
    up = Upstream()
    return RoutedGateway(RUN, RunRequirements(frozenset({"SOURCE_CODE"})), (PUBLIC,), LEDGER, {"public": up},
                         inventory=inv, risk_class=risk, observed_version=lambda m: version), up


def test_profile_needs_every_element_with_a_named_human_owner():
    validate_profile(PROFILE)
    for broken in ({k: v for k, v in PROFILE.items() if k != "ai_impact_assessment"},
                   {**PROFILE, "oversight_policy": {"owner": {"id": "bot", "kind": "agent_role"}}},
                   {**PROFILE, "acceptable_use": {"owner": OWNER, "per_risk_class": {"LOW": "x"}}}):
        with pytest.raises(ValidationError):
            validate_profile(broken)


def test_at_fr_pol_12_uninventoried_or_unqualified_model_is_refused(inv):
    """Proves AT-FR-POL-12 (component): uninventoried model refused."""
    g, up = gw(inv)
    with pytest.raises(PolicyDenied, match="NOT_QUALIFIED"):
        g.handle("/v1/messages", {}, req("claude-haiku-5-5"))
    inv.qualify(provider="api.anthropic.com", model_id="claude-haiku-5-5", model_version="2026-10-01",
                evidence=["conformance-probe:sha256:" + "a" * 64], actor=OWNER, at=AT)
    assert g.handle("/v1/messages", {}, req("claude-haiku-5-5"))[0] == 200
    with pytest.raises(PolicyDenied, match="not in the AI model inventory"):  # AT-FR-POL-12: NEGATIVE uninventoried-model-refused
        g.handle("/v1/messages", {}, req("claude-opus-5-5"))
    assert len(up.calls) == 1


def test_at_fr_pol_12_model_change_requires_requalification(inv):
    """Proves AT-FR-POL-12 (component): model change needs requalification."""
    inv.qualify(provider="api.anthropic.com", model_id="claude-haiku-5-5", model_version="2026-10-01",
                evidence=["probe-1"], actor=OWNER, at=AT)
    g, up = gw(inv, version="2026-12-01")                       # provider now serves a different version
    with pytest.raises(PolicyDenied, match="requalification"):  # AT-FR-POL-12: NEGATIVE model-change-refused-until-requalified
        g.handle("/v1/messages", {}, req("claude-haiku-5-5"))
    assert inv.entry("api.anthropic.com", "claude-haiku-5-5")["qualification"]["status"] == "REQUALIFICATION_REQUIRED"
    g_old, _ = gw(inv, version="2026-10-01")
    with pytest.raises(PolicyDenied):                             # stays refused until a human requalifies
        g_old.handle("/v1/messages", {}, req("claude-haiku-5-5"))
    with pytest.raises(PolicyDenied):
        inv.qualify(provider="api.anthropic.com", model_id="claude-haiku-5-5", model_version="2026-12-01",
                    evidence=["probe-2"], actor={"id": "asmh-router", "kind": "service"}, at=AT)
    inv.qualify(provider="api.anthropic.com", model_id="claude-haiku-5-5", model_version="2026-12-01",
                evidence=["probe-2"], actor=OWNER, at=AT)
    assert g.handle("/v1/messages", {}, req("claude-haiku-5-5"))[0] == 200  # AT-FR-POL-12: POSITIVE requalified-model-forwarded
    assert len(up.calls) == 1


def test_risk_class_and_unobservable_version(inv):
    inv.qualify(provider="api.anthropic.com", model_id="claude-haiku-5-5", model_version="v1", evidence=["p"],
                actor=OWNER, at=AT)
    g, _ = gw(inv, version="v1", risk="HIGH")
    with pytest.raises(PolicyDenied, match="risk class HIGH"):
        g.handle("/v1/messages", {}, req("claude-haiku-5-5"))
    g, _ = gw(inv, version=None)
    with pytest.raises(PolicyDenied, match="could not be observed"):
        g.handle("/v1/messages", {}, req("claude-haiku-5-5"))


def test_inventory_writes_are_human_and_complete(inv):
    with pytest.raises(PolicyDenied):
        inv.inventory(provider="p", model_id="m", limitations=["x"], risk_classes=["LOW"], owner=OWNER,
                      actor={"id": "bot", "kind": "agent_role"})
    with pytest.raises(ValidationError):
        inv.inventory(provider="p", model_id="m", limitations=[], risk_classes=["LOW"], owner=OWNER, actor=OWNER)
    with pytest.raises(PolicyDenied):
        inv.inventory(provider="api.anthropic.com", model_id="claude-haiku-5-5", limitations=["x"],
                      risk_classes=["LOW"], owner=OWNER, actor=OWNER)
    with pytest.raises(NotFound):
        inv.qualify(provider="p", model_id="nope", model_version="1", evidence=["e"], actor=OWNER, at=AT)
    with pytest.raises(ValidationError):
        ModelInventory(TransitionEngine(InMemoryStateStore(), guards={}, effects={}),
                       copy.deepcopy({k: v for k, v in PROFILE.items() if k != "ai_risk_register"}), project_id=PRJ)
