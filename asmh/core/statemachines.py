"""K2 state-machine model (S0.1.3). Loads the normative K2 YAML (verbatim copy of the baseline in
asmh/core/contracts/state-machines.yaml) into immutable typed records and answers the structural question the
transition algorithm asks first (LLD C02.2: `cur.state not in t.from -> Conflict`).

Guards, couplings, effects and the atomic transition algorithm are phase 1 work (E1.1, E1.16); this module never
decides a guard and never changes state.
"""
from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
from types import MappingProxyType
from typing import Mapping

import yaml

from asmh.core.interfaces import Conflict, NotFound

MACHINES = ("project", "task", "execution_run", "gate", "approval", "waiver", "requirement", "side_effect_intent",
            "release")


@dataclass(frozen=True)
class Transition:
    id: str
    machine: str
    from_states: frozenset[str]     # "*" in the YAML is expanded to every state of the machine (from_any=True)
    from_any: bool
    to: str
    trigger: str
    guard: str
    pre: tuple[str, ...]
    effects: tuple[str, ...]
    couples: tuple[str, ...]
    requires: tuple[str, ...]
    alone: bool | None
    alone_partners: tuple[str, ...]


@dataclass(frozen=True)
class Machine:
    name: str
    states: tuple[str, ...]
    initial: str
    terminal: frozenset[str]
    transitions: Mapping[str, Transition]


@dataclass(frozen=True)
class K2Model:
    version: str
    machines: Mapping[str, Machine]
    transitions: Mapping[str, Transition]          # by globally unique transition id
    invariants: Mapping[str, str]
    effect_registry: Mapping[str, Mapping[str, object]]

    def machine(self, name: str) -> Machine:
        try:
            return self.machines[name]
        except KeyError:
            raise NotFound(f"unknown K2 machine {name!r}") from None

    def transition(self, transition_id: str) -> Transition:
        try:
            return self.transitions[transition_id]
        except KeyError:
            raise NotFound(f"unknown K2 transition {transition_id!r}") from None

    def is_enabled_from(self, machine: str, state: str, transition_id: str) -> bool:
        """True iff transition_id belongs to machine and state is one of its source states."""
        m = self.machine(machine)
        if state not in m.states:
            raise NotFound(f"{state!r} is not a state of machine {machine!r}")
        t = m.transitions.get(transition_id)
        return t is not None and state in t.from_states

    def require_enabled(self, machine: str, state: str, transition_id: str) -> Transition:
        if not self.is_enabled_from(machine, state, transition_id):
            raise Conflict(f"transition {transition_id} is not enabled from {machine}.{state}",
                           machine=machine, state=state, transition_id=transition_id)
        return self.transitions[transition_id]


def _tuple(v) -> tuple[str, ...]:
    if v is None:
        return ()
    if isinstance(v, str):
        return (v,)
    return tuple(str(x) for x in v)


def parse(doc: dict) -> K2Model:
    machines, all_t = {}, {}
    for name in MACHINES:
        spec = doc[name]
        states = tuple(spec["states"])
        if len(set(states)) != len(states):
            raise ValueError(f"{name}: duplicate state")
        if spec["initial"] not in states:
            raise ValueError(f"{name}: initial state {spec['initial']} not declared")
        terminal = frozenset(spec.get("terminal") or ())
        if not terminal <= set(states):
            raise ValueError(f"{name}: undeclared terminal state(s) {sorted(terminal - set(states))}")
        ts = {}
        for raw in spec["transitions"]:
            src = list(raw["from"])
            any_ = "*" in src
            if any_ and src != ["*"]:
                raise ValueError(f"{name}.{raw['id']}: '*' must be the only source state")
            t = Transition(id=raw["id"], machine=name, from_states=frozenset(states if any_ else src), from_any=any_, to=raw["to"],
                           trigger=raw.get("trigger", ""), guard=raw.get("guard", "") or "", pre=_tuple(raw.get("pre")),
                           effects=_tuple(raw.get("effects")), couples=_tuple(raw.get("couples")),
                           requires=_tuple(raw.get("requires")), alone=raw.get("alone"),
                           alone_partners=_tuple(raw.get("alone_partners")))
            bad = (t.from_states | {t.to}) - set(states)
            if bad:
                raise ValueError(f"{name}.{t.id}: undeclared state(s) {sorted(bad)}")
            if t.id in all_t:
                raise ValueError(f"duplicate transition id {t.id}")
            ts[t.id] = all_t[t.id] = t
        machines[name] = Machine(name, states, spec["initial"], terminal, MappingProxyType(ts))
    inv = {i["id"]: i["text"] for i in doc.get("invariants", [])}
    eff = {k: MappingProxyType(dict(v)) for k, v in (doc.get("effect_registry") or {}).items()}
    return K2Model(str(doc.get("version")), MappingProxyType(machines), MappingProxyType(all_t), MappingProxyType(inv),
                   MappingProxyType(eff))


@lru_cache(maxsize=1)
def k2() -> K2Model:
    text = resources.files("asmh.core").joinpath("contracts", "state-machines.yaml").read_text(encoding="utf-8")
    return parse(yaml.safe_load(text))


@lru_cache(maxsize=1)
def guard_predicates() -> Mapping[str, object]:
    text = resources.files("asmh.core").joinpath("contracts", "guard-predicates.yaml").read_text(encoding="utf-8")
    return MappingProxyType({p["name"]: MappingProxyType(dict(p)) for p in yaml.safe_load(text)["predicates"]})


def base_name(call: str) -> str:
    """'capability_available(task_kind)' -> 'capability_available' (predicates and effects may carry arguments)."""
    return call.split("(", 1)[0].strip()
