"""Internal review of phases 0 to 2, the smaller rows on the composed plane: SW3-06 (one run that cannot start)."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

import tests.dev.test_integration_flow as F
from asmh.adapters.runflow import RunLauncher
from asmh.core.api import InMemoryStateStore, PolicyDenied, Unavailable
from tests.dev.test_integration_flow import evidence  # noqa: F401


@pytest.fixture
def p():
    return F.Platform(InMemoryStateStore())


# ------------------------------------------------------------------ SW3-06: one run that cannot start
def _requested(p, gone):
    """The REQUESTED runs of a fresh IMPLEMENTATION, each with its runtime chosen; `gone(i)`: that build is no longer
    registered (the adapter was rebuilt between T03 and R01)."""
    F.to_implementation(p)
    p.tick()
    runs = sorted((r for r in p.listing("execution_run") if r.state == "REQUESTED"),            # the build tasks first
                  key=lambda r: (p.proj("task", r.data["task_id"]).data["kind"] != "IMPLEMENTATION", r.entity_id))
    assert len(runs) > 1
    for i, r in enumerate(runs):
        p.eng.record_data("execution_run", r.entity_id, {"runtime": {
            "name": "pi", "version": "1", "adapter_digest": "sha256:" + ("bb" if gone(i) else "aa") * 32}},
            expected_version=r.version, project_id=p.prj, actor=F.RUNTIME, note="selected")
    cat = SimpleNamespace(declaration=lambda d: d if "aa" in d else None,
                          qualification_problem=lambda d: None if d else "not registered")
    return RunLauncher(p.eng, cat), [r.entity_id for r in runs]


def test_sw3_06_a_run_that_cannot_start_keeps_no_other_from_starting_and_its_lease_ends_it(p):
    launcher, (bad, *good) = _requested(p, lambda i: i == 0)
    assert launcher.launch_all(p.prj) == sorted(good)
    assert {p.state("execution_run", r) for r in good} == {"NEGOTIATING"} and p.state("execution_run", bad) == "REQUESTED"
    with pytest.raises(PolicyDenied, match="not registered"):                # nothing left but the refused one: said so
        launcher.launch_all(p.prj)
    tid = p.proj("execution_run", bad).data["task_id"]
    assert p.leases.reap(p.prj) == [] and p.state("task", tid) == "LEASED"   # its lease still runs
    p.clock.advance(hours=1)
    assert tid in p.leases.reap(p.prj)
    assert p.state("execution_run", bad) == "EXPIRED" and p.state("task", tid) == "READY"
    assert p.proj("task", tid).data["lease_expiries"] == 1 and p.leases.reap(p.prj) == []
    p.cp.dispatcher.drain()                                                  # R01's negotiation finds an ended run
    assert p.state("execution_run", bad) == "EXPIRED"
    p.tick()
    new = p.proj("task", tid).data["current_run_id"]
    assert p.state("task", tid) == "LEASED" and new != bad and not p.proj("execution_run", new).data.get("runtime")


def test_sw3_06_a_run_that_never_starts_ends_at_the_infrastructure_limit_and_an_outage_ends_the_turn(p, monkeypatch):
    launcher, (bad, *_) = _requested(p, lambda i: False)
    tid = p.proj("execution_run", bad).data["task_id"]
    for _ in range(12):                                                      # nobody can launch anything
        p.clock.advance(hours=1)
        p.leases.reap(p.prj)
        if p.state("task", tid) == "FAILED_TERMINAL":
            break
        p.tick()
    d = p.proj("task", tid).data
    assert p.state("task", tid) == "FAILED_TERMINAL" and d["last_failure_class"] == "INFRASTRUCTURE"

    def down(rid):
        raise Unavailable("the store is down")
    monkeypatch.setattr(launcher, "launch", down)
    monkeypatch.setattr(launcher, "requested", lambda pid: ["a", "b"])
    with pytest.raises(Unavailable):
        launcher.launch_all(p.prj)
