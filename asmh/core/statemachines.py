"""K2 state-machine model (S0.1.3). Loads the normative K2 YAML (verbatim copy of the baseline in
asmh/core/contracts/state-machines.yaml) with the owner-approved change-request overlays (K2_OVERLAYS: CR-0027, the
rejection limit named as a T07 cause; CR-0042, owner decision 7, the T16 consultation clause) into immutable typed records and answers the structural question the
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


# Approved change-request overlays on K2 (normative copies beside their CR records in governance/change-requests/;
# runtime copies in asmh/core/overlays/, byte-identical, checked by tests). The
# baseline copy asmh/core/contracts/state-machines.yaml stays byte-identical to design/baseline/05-contracts/.
K2_OVERLAYS = ("CR-0027.k2-t07-rejection-limit.yaml",
               # owner decision 7 (2026-12-23): T16 replans a requirement misunderstanding only after its consultation
               "CR-0042.k2-t16-consultation-before-replan.json")


def _alternatives(trigger: str) -> list[str]:
    """'suspend.requested (a | b)' -> ['suspend.requested', 'a', 'b']; 'x | y' -> ['x', 'y']."""
    head, _, rest = trigger.partition("(")
    parts = [head.strip()] if rest else []
    body = rest.rstrip().removesuffix(")") if rest else trigger
    return [p for p in parts + [a.strip() for a in body.split("|")] if p]


def _one_row(doc: dict, entry: dict, name: str) -> dict:
    spec = doc.get(entry["machine"])
    rows = [t for t in (spec or {}).get("transitions", []) if t.get("id") == entry["id"]]
    if len(rows) != 1:
        raise ValueError(f"{name}: {entry['machine']}.{entry['id']} is not a K2 transition")
    return rows[0]


def apply_overlay(doc: dict, overlay: dict, *, name: str = "overlay") -> dict:
    """Apply one approved K2 overlay to the raw K2 document `doc` (in place; returned). Fail closed (ValueError): the
    overlay must name the K2 version it applies to; each `replace_trigger` entry names an existing transition of its
    machine whose CURRENT trigger text equals `from` exactly, and `to` keeps every alternative of `from` in order
    (it may only add causes); each `narrow_guard` entry (CR-0042) names an existing transition whose CURRENT guard
    text equals `from` exactly and appends a non-empty clause starting with "; " to it (text only: it may only state a
    further condition; the predicates in `pre` stay as they are). An optional `note` documents the overlay. Nothing
    else of K2 can be changed by an overlay."""
    if not isinstance(overlay, dict) or not isinstance(overlay.get("cr"), str):
        raise ValueError(f"{name}: not a K2 change-request overlay")
    if overlay.get("applies_to") != f"state-machines.yaml {doc.get('version')}":
        raise ValueError(f"{name}: applies to {overlay.get('applies_to')!r}, not state-machines.yaml "
                         f"{doc.get('version')}")
    if set(overlay) - {"cr", "applies_to", "replace_trigger", "narrow_guard", "note"} or not (
            overlay.get("replace_trigger") or overlay.get("narrow_guard")):
        raise ValueError(f"{name}: an overlay may only replace trigger texts or narrow guard texts")
    if "note" in overlay and not isinstance(overlay["note"], str):
        raise ValueError(f"{name}: malformed note")
    for entry in overlay.get("narrow_guard") or []:
        if not isinstance(entry, dict) or set(entry) != {"machine", "id", "from", "append"} or \
                not all(isinstance(entry[k], str) and entry[k] for k in entry) or \
                not entry["append"].startswith("; ") or len(entry["append"].strip("; ")) == 0:
            raise ValueError(f"{name}: malformed narrow_guard entry {entry!r}")
        row = _one_row(doc, entry, name)
        if row.get("guard") != entry["from"]:
            raise ValueError(f"{name}: {entry['id']} guard is {row.get('guard')!r}, not the overlay's `from` (stale or "
                             f"misapplied overlay)")
        row["guard"] = entry["from"] + entry["append"]
    for entry in overlay.get("replace_trigger") or []:
        if not isinstance(entry, dict) or set(entry) != {"machine", "id", "from", "to"} or \
                not all(isinstance(entry[k], str) and entry[k] for k in entry):
            raise ValueError(f"{name}: malformed replace_trigger entry {entry!r}")
        rows = [_one_row(doc, entry, name)]
        if rows[0].get("trigger") != entry["from"]:
            raise ValueError(f"{name}: {entry['id']} trigger is {rows[0].get('trigger')!r}, not the overlay's "
                             f"`from` (stale or misapplied overlay)")
        old, new = _alternatives(entry["from"]), _alternatives(entry["to"])
        if [a for a in new if a in old] != old or len(set(new)) != len(new):
            raise ValueError(f"{name}: {entry['id']}: `to` must keep every alternative of `from` and only add causes")
        rows[0]["trigger"] = entry["to"]
    return doc


@lru_cache(maxsize=1)
def k2() -> K2Model:
    """The K2 model: the baseline copy with the approved overlays (K2_OVERLAYS) applied."""
    contracts = resources.files("asmh.core").joinpath("contracts")
    doc = yaml.safe_load(contracts.joinpath("state-machines.yaml").read_text(encoding="utf-8"))
    overlays = resources.files("asmh.core").joinpath("overlays")
    for name in K2_OVERLAYS:
        apply_overlay(doc, yaml.safe_load(overlays.joinpath(name).read_text(encoding="utf-8")), name=name)
    return parse(doc)


@lru_cache(maxsize=1)
def guard_predicates() -> Mapping[str, object]:
    text = resources.files("asmh.core").joinpath("contracts", "guard-predicates.yaml").read_text(encoding="utf-8")
    return MappingProxyType({p["name"]: MappingProxyType(dict(p)) for p in yaml.safe_load(text)["predicates"]})


def base_name(call: str) -> str:
    """'capability_available(task_kind)' -> 'capability_available' (predicates and effects may carry arguments)."""
    return call.split("(", 1)[0].strip()
