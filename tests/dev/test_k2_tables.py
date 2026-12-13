"""S0.1.3 (NFR-MT-01): table-driven tests for every K2 machine, generated from the K2 YAML (tools/gen_k2_tables.py).

The production model (asmh.core.statemachines) must reproduce every row and every cell of the enablement matrix;
the machines must be well formed, use only defined guard predicates and registered effects, and their state sets must
equal the K5 schema enums. The atomic transition engine (guards, couplings, effects) arrives in phase 1 (E1.1/E1.16)
and will be checked against the same tables."""
import hashlib
import json
import pathlib

import pytest

from asmh.core.interfaces import Conflict, NotFound
from asmh.core.statemachines import MACHINES, base_name, guard_predicates, k2
from asmh.schemas import k5

ROOT = pathlib.Path(__file__).resolve().parents[2]
TABLES = {m: json.loads((ROOT / "tests" / "dev" / "k2_tables" / f"{m}.table.json").read_text()) for m in MACHINES}
STATE_ENUM = {   # machine -> (schema key, JSON pointer of the state enum)
    "project": ("common.schema.json", "/$defs/projectState"),
    "task": ("entities/task.schema.json", "/properties/state"),
    "execution_run": ("entities/execution-run.schema.json", "/properties/state"),
    "gate": ("entities/release.schema.json", "/properties/gates/items/properties/state"),
    "approval": ("entities/approval.schema.json", "/allOf/*/then/properties/state"),
    "waiver": ("entities/approval.schema.json", "/allOf/*/else/properties/state"),
    "requirement": ("entities/requirement.schema.json", "/properties/state"),
    "side_effect_intent": ("events/side-effect-intent.schema.json", "/properties/state"),
    "release": ("entities/release.schema.json", "/properties/state"),
}


def test_contract_files_are_baseline_verbatim():
    for f in ("state-machines.yaml", "guard-predicates.yaml", "external-operations.yaml"):
        a = (ROOT / "asmh" / "core" / "contracts" / f).read_bytes()
        b = (ROOT / "design" / "baseline" / "05-contracts" / f).read_bytes()
        assert hashlib.sha256(a).digest() == hashlib.sha256(b).digest(), f


def test_every_machine_has_a_table():
    assert set(TABLES) == set(MACHINES) == set(k2().machines)
    assert sum(len(t["transitions"]) for t in TABLES.values()) == len(k2().transitions) == 106


@pytest.mark.parametrize("machine", MACHINES)
def test_machine_well_formed(machine):
    m = k2().machine(machine)
    assert list(m.states) == TABLES[machine]["states"] and m.initial == TABLES[machine]["initial"]
    assert sorted(m.terminal) == TABLES[machine]["terminal"]
    reach, grew = {m.initial}, True
    while grew:
        grew = False
        for t in m.transitions.values():
            if t.from_states & reach and t.to not in reach:
                reach.add(t.to); grew = True
    assert reach == set(m.states), f"unreachable: {set(m.states) - reach}"
    for t in m.transitions.values():
        assert t.from_any or not (t.from_states & m.terminal), f"{t.id} leaves a terminal state"
    for s in set(m.states) - m.terminal:
        assert any(s in t.from_states for t in m.transitions.values()), f"non-terminal dead state {s}"


@pytest.mark.parametrize("machine", MACHINES)
def test_state_set_equals_k5_enum(machine):
    key, ptr = STATE_ENUM[machine]
    node = [k5().schema(key)]
    for part in ptr.strip("/").split("/"):
        nxt = []
        for n in node:
            if part == "*" and isinstance(n, list):
                nxt += n
            elif isinstance(n, dict) and part in n:
                nxt.append(n[part])
        node = nxt
    enums = [n["enum"] for n in node if isinstance(n, dict) and "enum" in n]
    assert enums and any(set(e) == set(k2().machine(machine).states) for e in enums), (machine, enums)


ROWS = [(m, r) for m in MACHINES for r in TABLES[m]["transitions"]]


@pytest.mark.parametrize("machine,row", ROWS, ids=[f"{m}-{r['id']}" for m, r in ROWS])
def test_transition_row(machine, row):
    t = k2().transition(row["id"])
    assert t.machine == machine
    assert sorted(t.from_states) == row["from"] and t.from_any == row["from_any"]
    assert t.to == row["to"] and t.trigger == row["trigger"]
    assert list(t.pre) == row["pre"] and list(t.effects) == row["effects"] and list(t.couples) == row["couples"]
    preds = guard_predicates()
    for p in t.pre:
        assert base_name(p) in preds, f"{t.id}: predicate {p} not in guard-predicates.yaml"
    for e in t.effects:
        assert base_name(e) in k2().effect_registry, f"{t.id}: effect {e} not registered"
    for c in t.couples:
        assert k2().transition(c).machine != machine, f"{t.id} couples within its own machine"


CELLS = [(m, s, tid, en) for m in MACHINES for s, tid, en in TABLES[m]["enabled_matrix"]]


@pytest.mark.parametrize("machine,state,tid,enabled", CELLS, ids=[f"{m}-{s}-{t}" for m, s, t, _ in CELLS])
def test_enablement_matrix(machine, state, tid, enabled):
    assert k2().is_enabled_from(machine, state, tid) is enabled
    if enabled:
        assert k2().require_enabled(machine, state, tid).id == tid
    else:
        with pytest.raises(Conflict):
            k2().require_enabled(machine, state, tid)


def test_transition_of_other_machine_not_enabled():
    assert not k2().is_enabled_from("project", "INTAKE", "T01")


def test_unknown_state_and_machine():
    with pytest.raises(NotFound):
        k2().is_enabled_from("task", "NOPE", "T01")
    with pytest.raises(NotFound):
        k2().machine("nope")


def test_every_predicate_defined_is_used():
    used = {base_name(p) for t in k2().transitions.values() for p in t.pre}
    assert used == set(guard_predicates())
