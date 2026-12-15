"""Admission check 9's per-call reservation port as the real-model harness composes it (ws-a-cp18r, run 22)."""
from contextlib import contextmanager
from types import SimpleNamespace as NS

from asmh.security.gateway import GatewayConfig, Price
from asmh.security.model_routes import ModelRoute
from tests.dev.test_integration_flow import _call_reservation_of

ROUTE = ModelRoute("anthropic", GatewayConfig("api.anthropic.com", {"m": Price(2.0, 10.0)}, 10.0, lambda: "k"),
                   frozenset({"SOURCE_CODE"}), "US", True, 30)


def _engine(rows, tasks):
    class P:
        def list(self, entity):
            return [NS(data=r) for r in rows] if entity == "record:budget_reservation" else []

        def get(self, machine, eid):
            return NS(data={"kind": tasks[eid]}) if machine == "task" and eid in tasks else None

    @contextmanager
    def read():
        yield NS(projections=P())
    return NS(store=NS(read=read))


def _row(task, usd, tokens, pid="prj_1", purpose="model"):
    return {"project_id": pid, "purpose": purpose, "task_id": task, "maximum": {"cost_usd": usd, "tokens": tokens}}


def test_with_no_call_yet_the_port_gives_the_gateway_floor_at_the_route_limit():
    of = _call_reservation_of(_engine([], {}), ROUTE, "m")
    assert of({"project_id": "prj_1", "kind": "IMPLEMENTATION"}) == {"cost_usd": 0.65024, "tokens": 68096}


def test_the_port_gives_the_largest_reservation_of_the_kind_else_of_any_kind_in_the_project():
    rows = [_row("t1", 0.5, 90000), _row("t1", 0.76, 112106), _row("t2", 0.9, 150000),
            _row("t3", 5.0, 1, pid="prj_other"), _row("t2", 9.0, 1, purpose="judge")]
    of = _call_reservation_of(_engine(rows, {"t1": "IMPLEMENTATION", "t2": "DESIGN"}), ROUTE, "m")
    assert of({"project_id": "prj_1", "kind": "IMPLEMENTATION"}) == {"cost_usd": 0.76, "tokens": 112106}
    assert of({"project_id": "prj_1", "kind": "REPAIR"}) == {"cost_usd": 0.9, "tokens": 150000}
