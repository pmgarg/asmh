#!/usr/bin/env python3
"""Generate the K2 transition tables (S0.1.3) from the raw YAML, independently of asmh.core.statemachines.

One JSON table per machine under tests/dev/k2_tables/: every transition (from, to, trigger, pre, effects, couples)
and the full enablement matrix (state x transition -> enabled) that the table-driven tests check the implementation
against. Phase 1 reuses the same rows against the transition engine. CI regenerates and fails on a diff.

Owner-approved overlays (governance/change-requests/CR-*.yaml, runtime copies asmh/core/overlays/ listed in OVERLAYS) are applied
here independently: CR-0027 replaces the trigger text of task T07 (the rejection limit named as a cause); CR-0042
narrows the guard text of task T16 (owner decision 7; no table column changes). The entry's
`from` must equal the baseline text exactly, else generation fails."""
import argparse
import json
import os
import sys

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "asmh", "core", "contracts", "state-machines.yaml")
OUT = os.path.join(ROOT, "tests", "dev", "k2_tables")
OVERLAYS = ["CR-0027.k2-t07-rejection-limit.yaml", "CR-0042.k2-t16-consultation-before-replan.json"]
MACHINES = ["project", "task", "execution_run", "gate", "approval", "waiver", "requirement", "side_effect_intent", "release"]


def apply_overlays(doc):
    for name in OVERLAYS:
        ov = yaml.safe_load(open(os.path.join(ROOT, "asmh", "core", "overlays", name)))
        assert ov["applies_to"] == f"state-machines.yaml {doc['version']}", (name, ov["applies_to"])
        for e in ov.get("narrow_guard") or []:          # CR-0042: guard text only (the tables carry no guard text)
            (row,) = [t for t in doc[e["machine"]]["transitions"] if t["id"] == e["id"]]
            assert row["guard"] == e["from"] and e["append"].startswith("; "), (name, e["id"], row["guard"])
            row["guard"] = e["from"] + e["append"]
        for e in ov.get("replace_trigger") or []:
            (row,) = [t for t in doc[e["machine"]]["transitions"] if t["id"] == e["id"]]
            assert row["trigger"] == e["from"], (name, e["id"], row["trigger"])
            row["trigger"] = e["to"]
    return doc


def main():
    # V-IA-03: an unknown argument is refused, never a rewrite
    argparse.ArgumentParser(description="Write the K2 state machine tables").parse_args()
    doc = apply_overlays(yaml.safe_load(open(SRC)))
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
