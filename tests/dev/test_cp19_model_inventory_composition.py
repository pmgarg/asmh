"""Checkpoint 19 CP19-07 (S1.17.3, S1.17.5): the control plane reports whether every model gateway it composed enforces
B's model inventory (FR-POL-12) and supplier register; the production trial runner refuses a qualified trial otherwise
(tests/dev/test_production_runner.py). Development trials may still compose a gateway without them."""
from __future__ import annotations

from types import SimpleNamespace

from asmh.core.api import InMemoryStateStore
from tests.dev.test_integration_flow import Platform
from tests.dev.test_pi_adapter import LEDGER, LEDGER_RUN, ROUTE


def _gateway(p, inventory):
    return p.cp.model_gateway_for(ledger_run=LEDGER_RUN, ledger=LEDGER, routes=(ROUTE,), transports={},
                                  requirements_of=lambda s: None, inventory=inventory)


def test_a_plane_without_any_model_gateway_reports_it(tmp_path):
    p = Platform(InMemoryStateStore())
    assert p.cp.model_inventory_problems() == ["no model gateway is composed on this plane (S1.17.3)"]


def test_every_composed_gateway_must_enforce_the_inventory_and_its_supplier_register(tmp_path):
    p = Platform(InMemoryStateStore())
    _gateway(p, SimpleNamespace(suppliers=object()))
    assert p.cp.model_inventory_problems() == []
    _gateway(p, None)                                               # a second gateway without the gate
    assert p.cp.model_inventory_problems() == [
        "a model gateway is composed without the model inventory gate (S1.17.3, FR-POL-12)"]
    q = Platform(InMemoryStateStore())
    _gateway(q, SimpleNamespace(suppliers=None))
    assert q.cp.model_inventory_problems() == ["a model inventory is composed without the supplier register (S1.17.5)"]
