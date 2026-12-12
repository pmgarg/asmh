"""Test-only integration-checkpoint composition (mid-phase review A08).

The production ControlPlane (asmh/sched/composition.py) takes no stand-ins. The integration checkpoint and the
cross-workstream flow tests still need to drive transitions whose predicates no workstream implements yet; this
subclass, which lives under tests/ and is not packaged, is the only place that may supply them. Every stand-in is
listed in `cp.standins`, may never replace an owned implementation (refused by the base class), and records each
use in USED_STANDINS so the flow tests can assert exactly which ones the flow relied on. Nothing that runs on a
stand-in demonstrates that step end to end: the checkpoint report lists them as not demonstrated.
"""
from __future__ import annotations

from typing import Callable, Mapping

from asmh.sched.composition import ControlPlane

USED_STANDINS: set[str] = set()


def standin(name):
    def guard(ctx):
        USED_STANDINS.add(name)
        return True
    return guard


def standin_effect(name):
    def effect(ctx):
        USED_STANDINS.add(name)
    return effect


class CheckpointControlPlane(ControlPlane):
    """ControlPlane plus declared stand-ins, for tests only."""

    def __init__(self, store, directory, clock, *, standin_guards: Mapping[str, Callable] | None = None,
                 standin_effects: Mapping[str, Callable] | None = None, **kw):
        self._standin_guards = dict(standin_guards or {})
        self._standin_effects = dict(standin_effects or {})
        super().__init__(store, directory, clock, **kw)

    def _standin_parts(self):
        return self._standin_guards, self._standin_effects
