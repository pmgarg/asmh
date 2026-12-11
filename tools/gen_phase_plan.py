#!/usr/bin/env python3
"""Derive the per-story Phase 0 inventory table (requirements, MC flag, acceptance, research cards, prerequisites,
due risks) from implementation/baseline-inventory.json, so the plan's facts are generated, not retyped.
Usage: gen_phase_plan.py <phase> > table.md"""
import json, os, re, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
inv = json.load(open(os.path.join(ROOT, "implementation", "baseline-inventory.json")))
ph = int(sys.argv[1]) if len(sys.argv) > 1 else 0
R = {r["req_id"]: r for r in inv["requirements"]}
bl = open(os.path.join(ROOT, "design", "baseline", "06-backlog.md")).read()
pre = {m.group(1): m.group(2).strip() for m in re.finditer(r"^\| (S\d+\.\d+\.\d+) \|[^|]*\|[^|]*\|[^|]*\| ([^|]*) \|", bl, re.M)}
cards = {}
for c in inv["research_cards"]:
    for r in c["links"].get("srs", []):
        cards.setdefault(r, []).append(c["inventory_id"])
print("| Story | Reqs (MC) | LLD / contracts | Prerequisites | Research cards | Acceptance (backlog) |")
print("|---|---|---|---|---|---|")
for s in [s for s in inv["stories"] if s["phase"] == ph]:
    reqs = ", ".join(f"{r} ({'MC' if R[r]['mc'] == 'Yes' else '-'})" for r in s["reqs"])
    lld = "; ".join(sorted({f"{R[r]['lld']} / {R[r]['contracts'] or '-'}" for r in s["reqs"]}))
    rc = ", ".join(sorted({c for r in s["reqs"] for c in cards.get(r, [])})) or "-"
    print(f"| {s['id']} {s['title']} | {reqs} | {lld} | {pre.get(s['id'], '-')} | {rc} | {s['ac']} |")
