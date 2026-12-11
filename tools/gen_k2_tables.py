#!/usr/bin/env python3
"""Generate the K2 transition tables (S0.1.3) from the raw YAML, independently of asmh.core.statemachines.

One JSON table per machine under tests/dev/k2_tables/: every transition (from, to, trigger, pre, effects, couples)
and the full enablement matrix (state x transition -> enabled) that the table-driven tests check the implementation
against. Phase 1 reuses the same rows against the transition engine. CI regenerates and fails on a diff."""
import json
import os
import sys

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "asmh", "core", "contracts", "state-machines.yaml")
OUT = os.path.join(ROOT, "tests", "dev", "k2_tables")
MACHINES = ["project", "task", "execution_run", "gate", "approval", "waiver", "requirement", "side_effect_intent", "release"]


def main():
    doc = yaml.safe_load(open(SRC))
    os.makedirs(OUT, exist_ok=True)
    for name in MACHINES:
        m = doc[name]
        states = list(m["states"])
        rows, matrix = [], []
        for t in m["transitions"]:
            src = states if t["from"] == ["*"] else list(t["from"])
            rows.append({"id": t["id"], "from": sorted(src), "from_any": t["from"] == ["*"], "to": t["to"],
                         "trigger": t.get("trigger", ""), "pre": list(t.get("pre") or []), "effects": list(t.get("effects") or []),
                         "couples": list(t.get("couples") or [])})
            for s in states:
                matrix.append([s, t["id"], s in src])
        json.dump({"machine": name, "version": doc["version"], "states": states, "initial": m["initial"],
                   "terminal": sorted(m.get("terminal") or []), "transitions": rows, "enabled_matrix": matrix},
                  open(os.path.join(OUT, f"{name}.table.json"), "w"), indent=1)
    print("tables:", len(MACHINES), "transitions:", sum(len(doc[n]["transitions"]) for n in MACHINES))
    return 0


if __name__ == "__main__":
    sys.exit(main())
