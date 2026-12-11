"""Build the release PDFs (draft.6 delivery instruction): separate SRS, HLD and LLD documents, the K1-K6 contracts, and an assurance
pack, each with its own cover and table of contents. Also writes Markdown copies under the release names.
python3 tools/build_pdf.py   (needs pandoc, google-chrome and mermaid.min.js; set MERMAID_JS)"""
import subprocess, re, sys, os, shutil
OUT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); W = os.environ.get("ASMH_PDF_WORK", "/tmp/asmh-pdf"); os.makedirs(W, exist_ok=True)
MERMAID = os.environ.get("MERMAID_JS", "/tmp/mm/node_modules/mermaid/dist/mermaid.min.js")
VERSION = "1.0.0-draft.6"; DATE = "10 December 2026"
DOCS = [
 ("ASMH-SRS-v1.0", "Software Requirements Specification (SRS)", "What the system shall do: scope, stakeholders, requirements, mandatory controls, acceptance criteria and traceability.", ["02-SRS.md"]),
 ("ASMH-HLD-v1.0", "High-Level Design (HLD)", "Why and system-level how: context, the 20 components, trust zones, flows, deployment, technology choices and research attribution.", ["03-HLD.md"]),
 ("ASMH-LLD-v1.0", "Low-Level Design (LLD)", "Per-component algorithms, data models, state transitions and guards, failure and recovery, and test strategy.", ["04-LLD.md"]),
 ("ASMH-contracts-K1-K6-v1.0", "Engineering contracts K1 to K6", "Agent runtime, state machines, evidence and provenance, control-plane API, schemas and policy decisions.",
  ["05-contracts/K1-agent-runtime-contract.md", "05-contracts/K2-state-machines.md", "05-contracts/K3-evidence-provenance-feedback-contract.md", "05-contracts/K4-control-plane-api.md", "05-contracts/K5-schemas.md", "05-contracts/K6-policy-decision-contract.md"]),
 ("ASMH-security-threat-model-v1.0", "Security architecture and threat model", "Assets, STRIDE threats per boundary, trust zones, SSDF and SLSA mapping, deployment security.", ["08-security-architecture.md"]),
 ("ASMH-verification-evaluation-v1.0", "Verification and evaluation specification", "Verification levels, oracles, invariants and formal models, property tests, evaluation protocol, and the acceptance-test catalogue.", ["21-verification-evaluation-spec.md", "09-acceptance-tests.md"]),
 ("ASMH-standards-v1.0", "Standards applicability", "Platform and product standards with owners, enforcement points and evidence; not a compliance claim.", ["16-standards-applicability.md"]),
 ("ASMH-fidelity-matrix-v1.0", "Research fidelity matrix", "Every mechanism of the 26 papers across draft.4, draft.5 and draft.6, with verdict, deviation and links; plus the research-coverage matrix.", ["20-fidelity-matrix.md", "10-research-coverage.md"]),
 ("ASMH-RTM-backlog-v1.0", "Traceability matrix and implementation backlog", "Anchor to requirement, design, contract, story and test; the phase 0 to 8 backlog.", ["07-RTM.md", "06-backlog.md"]),
 ("ASMH-closure-risks-v1.0", "Closure and risk register", "Closure of review corrections K01 to K12, open risks, and the earlier audit closures J, H, G and F.", ["22-k-closure.md", "18-open-risk-register.md", "17-j-closure.md", "15-h-closure.md", "14-g-closure.md", "11-finding-closure.md"]),
 ("ASMH-regression-report-v1.0", "Architecture regression report", "Draft.4 vs draft.5 vs draft.6: components, phases, requirements, guards, state machines, schemas and paper mechanisms.", ["23-regression-report.md"]),
 ("ASMH-vertical-slices-v1.0", "Vertical-slice validation plans", "Three real agent-driven slices: web product, brownfield C++ library, scientific algorithm.", ["24-vertical-slices.md"]),
 ("ASMH-assurance-pack-v1.0", "Assurance pack", "Index, validation and simulation reports, and the frozen baseline anchors.",
  ["00-README.md", "12-validation-report.md", "13-simulation-report.md", "01-baseline-anchors.md"]),
]
mm = open(MERMAID).read()
css = """@page{size:A4;margin:16mm 14mm} body{font-family:'DejaVu Sans',Arial,sans-serif;font-size:9.5pt;line-height:1.4;color:#1a1a1a}
h1{font-size:18pt;border-bottom:2px solid #333;padding-bottom:4px} h2{font-size:13.5pt;margin-top:18px} h3{font-size:11pt} h4{font-size:10pt}
table{border-collapse:collapse;width:100%;margin:6px 0 10px;font-size:7.8pt;page-break-inside:auto} tr{page-break-inside:avoid}
th,td{border:1px solid #bbb;padding:3px 4px;vertical-align:top;text-align:left;word-break:break-word} th{background:#eef1f5} td:first-child,th:first-child{white-space:nowrap;width:1%}
code{font-size:8pt;background:#f4f4f4;padding:0 2px} pre{background:#f6f8fa;padding:6px;font-size:7.6pt;white-space:pre-wrap;border:1px solid #e1e4e8}
pre.mermaid{background:#fff;border:none;text-align:center;page-break-inside:avoid} pre.mermaid svg{max-height:230mm;max-width:100%;height:auto} .doc{page-break-before:always}
.cover{text-align:center;padding-top:180px;page-break-after:always} .cover h1{border:none;font-size:26pt} nav.toc{page-break-after:always;font-size:8.5pt} nav.toc ul{list-style:none;padding-left:14px} nav.toc a{color:#1a1a1a;text-decoration:none}"""
for name, title, scope, files in DOCS:
    md_all = []
    for f in files:
        t = open(os.path.join(OUT, f)).read(); md_all.append(re.sub(r"\A---\n.*?\n---\n", "", t, flags=re.S))
    body_md = "\n\n".join(md_all)
    h = subprocess.run(["pandoc", "-f", "gfm", "-t", "html", "--toc", "--toc-depth=2" if len(files) > 1 else "--toc-depth=3", "-s", "--metadata", f"title={title}"], input=body_md, capture_output=True, text=True, check=True).stdout
    toc = re.search(r'<nav id="TOC".*?</nav>', h, re.S); toc = toc.group(0).replace('<nav id="TOC"', '<nav class="toc"') if toc else ""
    body = re.search(r"<body>(.*)</body>", h, re.S).group(1); body = re.sub(r'<nav id="TOC".*?</nav>', "", body, flags=re.S); body = re.sub(r'<header id="title-block-header">.*?</header>', "", body, flags=re.S)
    body = re.sub(r'<pre class="mermaid"><code>(.*?)</code></pre>', lambda m: '<pre class="mermaid">' + m.group(1) + '</pre>', body, flags=re.S)
    cover = (f'<div class="cover"><h1>ASMH v1.0<br>{title}</h1><p style="font-size:12pt">{scope}</p><p>Version {VERSION} · {DATE} · Status: draft for review (draft.6 until the release gates pass)</p>'
             f'<p>Owner: platform owner (Prateek) · Baseline: ASMH v1.0 master document, frozen 7 December 2026</p><p style="font-size:9pt">Sources: {", ".join(files)}. Kernel results are contract simulation, not runtime evidence.</p></div>')
    doc = (f'<!DOCTYPE html><html><head><meta charset="utf-8"><title>{name}</title><style>{css}</style></head><body>{cover}<h1>Contents</h1>{toc}<section class="doc">{body}</section>'
           f'<script>{mm}</script><script>mermaid.initialize({{startOnLoad:false,theme:"neutral",securityLevel:"strict"}});mermaid.run({{querySelector:"pre.mermaid"}}).then(()=>{{document.title="READY"}});</script></body></html>')
    open(f"{W}/{name}.html", "w").write(doc)
    subprocess.run(["google-chrome", "--headless=new", "--no-sandbox", "--disable-gpu", "--virtual-time-budget=30000", "--no-pdf-header-footer", f"--print-to-pdf={W}/{name}.pdf", f"file://{W}/{name}.html"], check=True, capture_output=True)
    shutil.copy(f"{W}/{name}.pdf", os.path.join(OUT, f"{name}.pdf"))
    if len(files) == 1:     # Markdown copy under the release name (generated; the numbered file is the same text)
        open(os.path.join(OUT, f"{name}.md"), "w").write(open(os.path.join(OUT, files[0])).read())
    print("built", name)
