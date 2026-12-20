"""Checkpoint 19 CP19-07 (S1.17.3, S1.17.5): the control plane reports whether every model gateway it composed enforces
B's model inventory (FR-POL-12) and supplier register; the production trial runner refuses a qualified trial otherwise
(tests/dev/test_production_runner.py). Development trials may still compose a gateway without them."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from asmh.core.api import InMemoryStateStore, ValidationError, new_id
from asmh.policy.api import SupplierRegister
from asmh.security.api import ModelInventory
from tests.dev.test_ai_governance import PROFILE
from tests.dev.test_integration_flow import Platform
from tests.dev.test_pi_adapter import LEDGER, LEDGER_RUN, ROUTE


# checkpoint 24 review CP23-06 residual: every paid composition now needs a current $0 replay gate pass; these tests
# exercise the layers below that gate with recording fakes (conftest.replay_gate_stand_in; the gate's own tests:
# test_cp25_paid_composition_gate.py, test_cp24_replay_authority.py, test_cp22d_replay_gate.py)
pytestmark = pytest.mark.usefixtures("replay_gate_stand_in")


def _gateway(p, inventory):
    return p.cp.model_gateway_for(ledger_run=LEDGER_RUN, ledger=LEDGER, routes=(ROUTE,), transports={},
                                  requirements_of=lambda s: None, inventory=inventory,
                                  observed_version=lambda m: "v1")


def _inventory(p, suppliers=True):
    prj = new_id("prj")
    return ModelInventory(p.cp.engine, PROFILE, project_id=prj,
                          suppliers=SupplierRegister(p.cp.engine, project_id=prj) if suppliers else None)


def test_a_plane_without_any_model_gateway_reports_it(tmp_path):
    p = Platform(InMemoryStateStore())
    assert p.cp.model_inventory_problems() == ["no model gateway is composed on this plane (S1.17.3)"]


def test_every_composed_gateway_must_enforce_the_inventory_and_its_supplier_register(tmp_path):
    p = Platform(InMemoryStateStore())
    _gateway(p, _inventory(p))
    assert p.cp.model_inventory_problems() == []
    _gateway(p, None)                                               # a second gateway without the gate
    assert p.cp.model_inventory_problems() == [
        "a model gateway is composed without the model inventory gate (S1.17.3, FR-POL-12)"]
    q = Platform(InMemoryStateStore())
    _gateway(q, _inventory(q, suppliers=False))
    assert q.cp.model_inventory_problems() == ["a model inventory is composed without the supplier register (S1.17.5)"]
    # checkpoint 24: a stand-in object claiming a supplier register is no inventory gate (refused at composition)
    for fake in (SimpleNamespace(suppliers=object()), SimpleNamespace(suppliers=None)):
        with pytest.raises(ValidationError, match="this plane's engine"):
            _gateway(Platform(InMemoryStateStore()), fake)
