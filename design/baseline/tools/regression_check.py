"""Draft.6 architecture regression check: draft.6 against the draft.4 regression baseline and the draft.5 functional baseline.
Nothing in a baseline may disappear or be weakened: requirement ids, mandatory-control flags, priorities, schema files, LLD sections,
guard predicates and state-machine transitions. Usage: python3 tools/regression_check.py <draft4-root> <draft5-root> [<draft6-root>]
Writes work/regression-structural.json and exits 1 on any loss."""
import glob, json, os, re, sys, yaml
def load(d):
    src = os.path.join(d, "tools", "source-data"); R = []
    for f in sorted(glob.glob(src + "/reqs*.yaml")): R.extend(yaml.safe_load(open(f)))
    reqs = {r["id"]: r for r in R}
    sch = {os.path.relpath(f, d + "/05-contracts/schemas") for f in glob.glob(d + "/05-contracts/schemas/**/*.json", recursive=True)}
    secs = set(re.findall(r"^### (C\d\d\.\d+)", open(src + "/docs/lld.md").read(), re.M))
    gids = {x["name"] for x in yaml.safe_load(open(src + "/contracts/guard-predicates.yaml"))["predicates"]}
    trans = set()
    for name, mm in yaml.safe_load(open(src + "/contracts/state-machines.yaml")).items():
        if isinstance(mm, dict):
            for t in mm.get("transitions") or []: trans.add(f"{name}:{t.get('id') if isinstance(t, dict) else t}")
    comps = {c["id"] for c in yaml.safe_load(open(src + "/components.yaml"))}
    phases = len(yaml.safe_load(open(src + "/backlog.yaml"))["phases"])
    return dict(reqs=reqs, sch=sch, secs=secs, gids=gids, trans=trans, comps=comps, phases=phases)
def main(d4, d5, d6):
    B = {"draft.4": load(d4), "draft.5": load(d5)}; b = load(d6); out = {}; bad = False
    for name, a in B.items():
        r = {"requirements_missing": sorted(set(a["reqs"]) - set(b["reqs"])),
             "mandatory_control_lowered": sorted(x for x in a["reqs"] if x in b["reqs"] and a["reqs"][x].get("mc") and not b["reqs"][x].get("mc")),
             "priority_changed": sorted(x for x in a["reqs"] if x in b["reqs"] and a["reqs"][x].get("p") != b["reqs"][x].get("p")),
             "schemas_missing": sorted(a["sch"] - b["sch"]), "lld_sections_missing": sorted(a["secs"] - b["secs"]),
             "guards_missing": sorted(a["gids"] - b["gids"]), "transitions_missing": sorted(a["trans"] - b["trans"]),
             "components_changed": sorted(a["comps"] ^ b["comps"]), "phases": [a["phases"], b["phases"]],
             "counts": {k: [len(a[k]), len(b[k])] for k in ("reqs", "sch", "secs", "gids", "trans", "comps")}}
        bad |= any(r[k] for k in r if k not in ("counts", "phases")) or a["phases"] != b["phases"]
        out[name] = r
    os.makedirs(os.path.join(d6, "work"), exist_ok=True)
    json.dump(out, open(os.path.join(d6, "work", "regression-structural.json"), "w"), indent=1)
    for k, v in out.items(): print(k, {x: (y if x in ("counts", "phases") else len(y)) for x, y in v.items()})
    return 1 if bad else 0
if __name__ == "__main__":
    a = sys.argv[1:]; root = a[2] if len(a) > 2 else os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    sys.exit(main(a[0], a[1], root))
