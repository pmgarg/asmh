"""C6 (checkpoint 12): every run records what answered its model calls, read from the composed gateway (B's
RoutedGateway) at start: PROVIDER when B's gateway forwards through PinnedHTTPS to the provider host, TEST_DOUBLE
for a scripted model on another transport. The run result record carries it; an unrecorded run is UNRECORDED, never
assumed to be a real model."""
from __future__ import annotations

import pytest

from asmh.adapters.api import MODEL_RECORD, model_provenance_of, record_model_provenance
from asmh.adapters.pi.adapter import model_provenance
from asmh.adapters.pi.model_channel import unix_transport
from asmh.core.api import Conflict, InMemoryStateStore, NotFound, ReadView, TransitionEngine
from asmh.security.model_routes import ScriptedTransport  # B cp45: a test double declares paid=False
from asmh.security.api import RoutedGateway, RunRequirements
from tests.dev.test_pi_adapter import LEDGER, LEDGER_RUN, ROUTE
from tests.dev.k5_fixtures import k5_run

SVC = {"id": "fx", "kind": "service"}


# checkpoint 24 review CP23-06 residual: every paid composition now needs a current $0 replay gate pass; these tests
# exercise the layers below that gate with recording fakes (conftest.replay_gate_stand_in; the gate's own tests:
# test_cp25_paid_composition_gate.py, test_cp24_replay_authority.py, test_cp22d_replay_gate.py)
pytestmark = pytest.mark.usefixtures("replay_gate_stand_in")


def gateway(transports):
    return RoutedGateway(LEDGER_RUN, RunRequirements(frozenset({"SOURCE_CODE"})), (ROUTE,), LEDGER, transports)


def test_the_provider_path_is_provider_and_any_other_transport_is_a_test_double(tmp_path):
    real = model_provenance(gateway({}), "claude-haiku-5-5")
    assert real["model_source"] == "PROVIDER" and real["route"] == ROUTE.name and real["model_id"] == "claude-haiku-5-5"
    assert real["upstream"].startswith(ROUTE.gateway.upstream_host + ":")
    double = model_provenance(gateway({ROUTE.name: ScriptedTransport(unix_transport(tmp_path / "model.sock"))}), "claude-haiku-5-5")
    assert double["model_source"] == "TEST_DOUBLE" and double["transport"].startswith("unix_transport")
    assert model_provenance(object())["model_source"] == "TEST_DOUBLE"         # no gateway: never PROVIDER


def test_the_record_is_written_once_and_an_unrecorded_run_is_never_a_real_model():
    store = InMemoryStateStore()
    eng = TransitionEngine(store, guards={}, effects={})
    with pytest.raises(NotFound):
        record_model_provenance(eng, "run_01J00000000000000000000099", {"model_source": "PROVIDER"})
    eng.create("execution_run", "run_01J00000000000000000000001", project_id="prj_01J00000000000000000000001", actor=SVC,
               idempotency_key="r", data=k5_run("tsk_01J00000000000000000000001", **{"task_id": "tsk_01J00000000000000000000001", "project_id": "prj_01J00000000000000000000001"}))
    with store.read() as u:
        assert model_provenance_of(ReadView(u), "run_01J00000000000000000000001") == {"model_source": "UNRECORDED"}
    prov = {"model_source": "TEST_DOUBLE", "route": "r", "model_id": "m", "transport": "unix_transport"}
    record_model_provenance(eng, "run_01J00000000000000000000001", prov)
    record_model_provenance(eng, "run_01J00000000000000000000001", prov)                 # same: no-op
    with pytest.raises(Conflict):
        record_model_provenance(eng, "run_01J00000000000000000000001", {**prov, "model_source": "PROVIDER"})
    with store.read() as u:
        assert model_provenance_of(ReadView(u), "run_01J00000000000000000000001") == prov
        assert u.projections.get(f"record:{MODEL_RECORD}", "run_01J00000000000000000000001") is not None
