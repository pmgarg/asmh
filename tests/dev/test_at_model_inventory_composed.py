"""Checkpoint 24 (S1.17.3, FR-POL-12; open integration item "ModelInventory (RoutedGateway(inventory=)) is not
composed"): the control plane composes B's model inventory gate itself.

Before: ControlPlane.model_gateway_for built B's RoutedGateway with whatever `inventory=` the caller passed, and no
composer passed one (the plane's gateway routed every model without the inventory gate); model_inventory_problems()
took any object with a `suppliers` attribute as "the inventory is enforced". Now `ControlPlane(ai_governance=<the AI
governance profile>)` makes every gateway the plane builds gate each call through B's ModelInventory over the plane's
OWN engine and the run's committed project's SupplierRegister; a caller's own inventory must be B's ModelInventory
over the same engine.

Trust anchors (what the gate trusts, who can write it):
* the AI governance profile: the composition root's argument (deployment code); validated at composition.
* inventory and qualification records (`record:ai_model`) and supplier records (`record:supplier`) in the plane's
  state store: written only by in-process code holding the engine (B's ModelInventory / SupplierRegister; human
  actor required for inventory and qualification, the router service only for REQUALIFICATION_REQUIRED). No run
  endpoint or proposal kind writes them. Residual (stated): the human actor is the in-process caller's claim, not a
  signature.
* the run's project: the committed execution_run record (never the start request's word).
* the served model version: the composer's `observed_version` port (e.g. the conformance probe).
Probes: ABSENT (no profile; model not inventoried; no observation port), EMPTY (empty profile), OLDER COPY (the old
qualified version observed again after a change stays refused until a human requalifies), ALTERED WITH ITS METADATA
(a stand-in inventory object; a real ModelInventory over another engine; a service actor qualifying), ALTERNATE PATH
(a run id with no committed run; a second project whose supplier is not qualified there)."""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from asmh.core.api import InMemoryStateStore, PolicyDenied, SqliteStateStore, ValidationError, new_id
from asmh.core.store import InMemoryStateStore as _Mem
from asmh.core.transitions import TransitionEngine
from asmh.security.ai_governance import ModelInventory
from asmh.security.api import RunRequirements, ScriptedTransport
from tests.dev import test_integration_flow as IF
from tests.dev.test_ai_governance import PROFILE
from tests.dev.test_pi_adapter import LEDGER, LEDGER_RUN, ROUTE
from tests.dev.test_risk_supplier_baseline import qrec

OWNER = {"id": "olivia", "kind": "human"}
AT = "2026-12-12T00:00:00.000Z"
PROVIDER = ROUTE.gateway.upstream_host                      # the route's provider host (scripted, no spend)
MODEL = "claude-haiku-5-5"


# checkpoint 24 review CP23-06 residual: every paid composition now needs a current $0 replay gate pass; these tests
# exercise the layers below that gate with recording fakes (conftest.replay_gate_stand_in; the gate's own tests:
# test_cp25_paid_composition_gate.py, test_cp24_replay_authority.py, test_cp22d_replay_gate.py)
pytestmark = pytest.mark.usefixtures("replay_gate_stand_in")


def _plane(tmp_path, **kw):
    tmp_path.mkdir(parents=True, exist_ok=True)
    ws = IF._workspace(tmp_path)
    p = IF.Platform(SqliteStateStore(tmp_path / "state.db"), workspace_of=lambda run: ws, **kw)
    _, impl = IF.to_implementation(p, budget={"tokens": 60000, "cost_usd": 1.0, "wall_seconds": 86400})
    p.tick()
    IF.run_task(p, impl)
    return p, p.proj("task", impl).data["current_run_id"]


def _gateway_for(p, forwarded, served, **kw):
    def upstream(path, headers, body):
        forwarded.append(json.loads(body))
        return 200, "application/json", json.dumps({"usage": {"input_tokens": 20, "output_tokens": 10}}).encode()
    return p.cp.model_gateway_for(ledger_run=LEDGER_RUN, ledger=LEDGER, routes=(ROUTE,),
                                  transports={"public": ScriptedTransport(upstream)},
                                  requirements_of=lambda req: RunRequirements(frozenset({"SOURCE_CODE"})),
                                  observed_version=lambda model: served["version"], **kw)


def _call(gw, model=MODEL):
    body = json.dumps({"model": model, "max_tokens": 16, "messages": [{"role": "user", "content": "hi"}]}).encode()
    st, _c, out = gw.handle("/v1/messages", {"content-type": "application/json"}, body)
    assert st == 200, out
    return st


def test_at_fr_pol_12_the_plane_composes_the_inventory_gate_into_every_model_gateway(tmp_path):
    """Proves AT-FR-POL-12 on the composed control plane with the plane's OWN inventory gate (durable SQLite store,
    a committed build run, the gateway C's PiAdapter port gets from ControlPlane.model_gateway_for with no inventory
    passed by the caller): (1) an uninventoried model is refused before anything reaches the provider; (2) a model
    change (the provider serves another version) triggers requalification: the entry is REQUALIFICATION_REQUIRED in
    the durable store, the model is refused until a human requalifies it, then forwarded again."""
    p, run = _plane(tmp_path, ai_governance=PROFILE)
    served, forwarded = {"version": "2026-10-01"}, []
    gateway_for = _gateway_for(p, forwarded, served)
    assert p.cp.model_inventory_problems() == []
    gw = gateway_for({"run_id": run})
    assert isinstance(gw.inventory, ModelInventory) and gw.inventory.engine is p.cp.engine
    assert gw.inventory.suppliers.engine is p.cp.engine and gw.inventory.suppliers.project_id == p.prj

    # (1) uninventoried: refused, nothing forwarded
    with pytest.raises(PolicyDenied, match="not in the AI model inventory"):  # AT-FR-POL-12: NEGATIVE uninventoried-model-refused-before-the-provider
        _call(gw)
    inv = p.cp.model_inventory(p.prj)                                 # the plane's own records
    inv.inventory(provider=PROVIDER, model_id=MODEL, limitations=["no images in phase 1"], risk_classes=["LOW"],
                  owner=OWNER, actor=OWNER)
    with pytest.raises(PolicyDenied, match="supplier .* is not qualified"):
        _call(gw)                                                     # FR-POL-13 on the same gate
    inv.suppliers.qualify(kind="MODEL", identity=PROVIDER, record=qrec(PROVIDER), actor=OWNER, at=AT)
    with pytest.raises(PolicyDenied, match="NOT_QUALIFIED"):
        _call(gw)                                                     # inventoried, not yet qualified
    with pytest.raises(PolicyDenied, match="human"):
        inv.qualify(provider=PROVIDER, model_id=MODEL, model_version="2026-10-01", evidence=["probe-1"],
                    actor={"id": "asmh-router", "kind": "service"}, at=AT)
    assert forwarded == []
    inv.qualify(provider=PROVIDER, model_id=MODEL, model_version="2026-10-01", evidence=["probe-1"], actor=OWNER,
                at=AT)
    assert _call(gw) == 200 and len(forwarded) == 1  # AT-FR-POL-12: POSITIVE inventoried-qualified-model-forwarded
    with pytest.raises(PolicyDenied, match="not in the AI model inventory"):
        _call(gw, "claude-opus-5-5")                                  # another, uninventoried model

    # (2) model change -> requalification before use
    served["version"] = "2026-12-01"
    with pytest.raises(PolicyDenied, match="requalification"):  # AT-FR-POL-12: NEGATIVE model-change-refused-until-requalified
        _call(gw)
    p.store.close()
    reopened = SqliteStateStore(tmp_path / "state.db")               # the durable record, not the gateway's memory
    try:
        with reopened.read() as u:
            rec = [x.data for x in u.projections.list("record:ai_model")]
        assert [r["qualification"]["status"] for r in rec] == ["REQUALIFICATION_REQUIRED"]  # AT-FR-POL-12: NEGATIVE model-change-durably-requires-requalification
        assert rec[0]["qualification"]["observed_version"] == "2026-12-01"
    finally:
        reopened.close()
    p2 = IF.Platform(SqliteStateStore(tmp_path / "state.db"), ai_governance=PROFILE)   # a new process on the store
    served2, forwarded2 = {"version": "2026-10-01"}, []
    gw2 = _gateway_for(p2, forwarded2, served2)({"run_id": run})
    with pytest.raises(PolicyDenied, match="REQUALIFICATION_REQUIRED"):
        _call(gw2)                       # OLDER COPY: the old qualified version observed again is still refused
    p2.cp.model_inventory(p.prj).qualify(provider=PROVIDER, model_id=MODEL, model_version="2026-12-01",
                                         evidence=["probe-2"], actor=OWNER, at=AT)
    served2["version"] = "2026-12-01"
    assert _call(gw2) == 200 and len(forwarded2) == 1 and len(forwarded) == 1  # AT-FR-POL-12: POSITIVE requalified-model-forwarded-again


def test_the_inventory_gate_trusts_only_the_planes_own_records(tmp_path):
    """Trust-anchor probes of the composed gate: ABSENT / EMPTY profile, a stand-in or foreign-engine inventory
    (ALTERED WITH ITS METADATA), no served-version port, and ALTERNATE PATHS (an uncommitted run id; a project whose
    supplier is not qualified)."""
    p, run = _plane(tmp_path)                                         # ABSENT: no governance profile composed
    served, forwarded = {"version": "v1"}, []
    _gateway_for(p, forwarded, served)
    assert p.cp.model_inventory_problems() == [
        "a model gateway is composed without the model inventory gate (S1.17.3, FR-POL-12)"]
    with pytest.raises(PolicyDenied, match="no AI governance profile"):
        p.cp.model_inventory(p.prj)
    # ALTERED WITH ITS METADATA: a stand-in claiming a supplier register, or B's inventory over another engine
    with pytest.raises(ValidationError, match="this plane's engine"):
        _gateway_for(p, forwarded, served, inventory=SimpleNamespace(suppliers=object()))
    other = ModelInventory(TransitionEngine(_Mem(), guards={}, effects={}), PROFILE, project_id=p.prj)
    with pytest.raises(ValidationError, match="this plane's engine"):
        _gateway_for(p, forwarded, served, inventory=other)

    with pytest.raises(ValidationError):                              # EMPTY profile: refused at composition
        q = IF.Platform(InMemoryStateStore(), ai_governance={})
        q.cp.model_gateway_for(ledger_run=LEDGER_RUN, ledger=LEDGER, routes=(ROUTE,), transports={},
                               requirements_of=lambda req: None)

    g, run_g = _plane(tmp_path / "g", ai_governance=PROFILE)
    g.cp.model_gateway_for(ledger_run=LEDGER_RUN, ledger=LEDGER, routes=(ROUTE,), transports={},
                           requirements_of=lambda req: RunRequirements(frozenset({"SOURCE_CODE"})))
    assert g.cp.model_inventory_problems() == [          # ABSENT observation port: the gate could never forward
        "a model inventory gate is composed without the served-version observation port (observed_version; "
        "FR-POL-12 requalification on model change)"]
    fwd, srv = [], {"version": "v1"}
    gateway_for = _gateway_for(g, fwd, srv)
    with pytest.raises(PolicyDenied, match="committed project"):
        gateway_for({"run_id": new_id("run")})                      # ALTERNATE PATH: no committed run
    inv = g.cp.model_inventory(g.prj)
    inv.inventory(provider=PROVIDER, model_id=MODEL, limitations=["x"], risk_classes=["LOW"], owner=OWNER, actor=OWNER)
    other_project = g.cp.model_inventory(new_id("prj"))             # ALTERNATE PATH: supplier qualified elsewhere
    other_project.suppliers.qualify(kind="MODEL", identity=PROVIDER, record=qrec(PROVIDER), actor=OWNER, at=AT)
    other_project.qualify(provider=PROVIDER, model_id=MODEL, model_version="v1", evidence=["p"], actor=OWNER, at=AT)
    with pytest.raises(PolicyDenied, match="supplier .* is not qualified"):
        _call(gateway_for({"run_id": run_g}))                        # this run's project never qualified the supplier
    assert fwd == []
