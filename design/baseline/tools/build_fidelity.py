"""Draft.6: build the research fidelity matrix (20-fidelity-matrix.md) and the per-mechanism part of the architecture regression report
(23-regression-report.md, section 3) from tools/source-data/fidelity/Pnn.yaml. Run after build_docs.py."""
import collections, glob, os, yaml
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "tools", "source-data")
cards = [yaml.safe_load(open(f)) for f in sorted(glob.glob(os.path.join(SRC, "fidelity", "P*.yaml")))]
papers = {k: v for k, v in yaml.safe_load(open(os.path.join(SRC, "research-coverage.yaml")))["papers"].items()}
cell = lambda x: str(x if x is not None else "").replace("|", "/").replace("\n", " ")
def links(L):
    out = []
    for k in ("srs", "hld", "lld", "contract", "test"):
        v = L.get(k) or []
        out.append(f"{k.upper()}: " + (", ".join(map(str, v)) if v else "none"))
    return "; ".join(out)
V = collections.Counter(c["verdict"] for d in cards for c in d["cards"])
n_prior = sum(len(p["mechanisms"]) for p in papers.values())
L = ["---", "title: ASMH research fidelity matrix (draft.6)", "---", "", "# Research fidelity matrix (draft.6)", "",
     "Each of the 26 papers was re-read in sequence for draft.6 (10 December 2026). Every mechanism has one card: the paper section, the "
     "algorithm and why the paper uses it, the original mechanism, how draft.4, draft.5 and draft.6 realise it, a verdict, the deviation "
     "where there is one, and links to the SRS, HLD, LLD, contract and executable test. Source: `tools/source-data/fidelity/Pnn.yaml`; the "
     "validator (CHK-09) checks every link and that every earlier mechanism is covered.", "",
     f"* Papers: {len(cards)}. Cards: {sum(V.values())}. Earlier mechanisms covered: {n_prior} of {n_prior}.",
     "* Verdicts: " + ", ".join(f"{k} {V[k]}" for k in ("PRESERVED", "IMPROVED", "ADAPTED", "EXTENSION", "WEAKENED", "REMOVED")) + ".",
     "* PRESERVED: the paper's mechanism is in the design as published. IMPROVED: the same mechanism made stricter or executable. ADAPTED: "
     "changed for ASMH's setting, with the deviation stated. EXTENSION: not in the paper (an earlier draft attributed it; now labelled). "
     "WEAKENED or REMOVED: needs a change proposal approved by Prateek; draft.6 has none.",
     "* Fidelity is about the design. A mechanism with tests is exercised by the reference kernel on simulated inputs; nothing is RUNTIME_VERIFIED.", ""]
for d in cards:
    L += [f"## {d['paper']} {d['title']}", "", f"**Read scope.** {d['read_scope']}", "", f"**Experimental basis.** {d['experimental_basis']}", "",
          "| # | Mechanism | Section | Verdict | Final realisation | Deviation |", "|---|---|---|---|---|---|"]
    for i, c in enumerate(d["cards"], 1):
        L.append(f"| {i} | {cell(c['m'])} | {cell(c['sec'])} | {c['verdict']} | {cell(c['final'])} | {cell(c.get('deviation') or '')} |")
    L.append("")
    for i, c in enumerate(d["cards"], 1):
        L += [f"**{d['paper']}.{i} {cell(c['m'])}**", "",
              f"* Algorithm: {cell(c['algorithm'])}", f"* Motivation: {cell(c['motivation'])}", f"* Original: {cell(c['original'])}",
              f"* Draft.4: {cell(c['d4'])}", f"* Draft.5: {cell(c['d5'])}", f"* Links: {links(c['links'])}", ""]
    if d.get("excluded"):
        L += ["Excluded:", ""] + [f"* {cell(x.get('m') or x.get('t'))}: {cell(x.get('reason') or x.get('why'))}" for x in d["excluded"]] + [""]
    if d.get("spec_amendments"):
        L += ["Specification amendments (applied to the SRS text at build time):", ""] + [f"* {a['id']} ({a['req']}): {cell(a['add'])}" for a in d["spec_amendments"]] + [""]
open(os.path.join(ROOT, "20-fidelity-matrix.md"), "w").write("\n".join(L) + "\n")
# regression table: every card, draft.4 -> draft.5 -> draft.6
R = ["| Paper | Mechanism | Draft.4 | Draft.5 | Draft.6 | Verdict |", "|---|---|---|---|---|---|"]
for d in cards:
    for c in d["cards"]:
        R.append(f"| {d['paper']} | {cell(c['m'])} | {cell(c['d4'])} | {cell(c['d5'])} | {cell(c['final'])} | {c['verdict']} |")
open(os.path.join(ROOT, "work", "regression-table.md"), "w").write("\n".join(R) + "\n")
print(f"fidelity matrix: {len(cards)} papers, {sum(V.values())} cards, {dict(V)}")
