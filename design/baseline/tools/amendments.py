"""Draft.6: the spec amendments recorded on the fidelity cards (source-data/fidelity/Pnn.yaml, spec_amendments) are applied to the
requirement text at load time, so the cards stay the single source. Used by build_docs.py and validate_contracts.py."""
import glob, os, yaml


def load(src):
    out = []
    for f in sorted(glob.glob(os.path.join(src, "fidelity", "P*.yaml"))):
        d = yaml.safe_load(open(f))
        out += [dict(a, paper=d["paper"]) for a in d.get("spec_amendments") or []]
    r2 = os.path.join(src, "amendments-r2.yaml")      # draft.6 round 2: amendments from independent review round 23, not from a paper card
    if os.path.exists(r2): out += [dict(a, paper="review round 23") for a in yaml.safe_load(open(r2)) or []]
    return out


def apply(reqs, src):
    """Appends each amendment to its requirement's text and lists its id under `amendments`. Unknown requirement ids are returned."""
    by = {r["id"]: r for r in reqs}; missing = []
    for a in load(src):
        r = by.get(a["req"])
        if r is None: missing.append(a["id"]); continue
        if a["id"] in (r.get("amendments") or []): continue
        r["t"] = r["t"].rstrip() + f" Draft.6 amendment {a['id']} ({a['paper']}): {a['add']}"
        r.setdefault("amendments", []).append(a["id"])
    return missing
