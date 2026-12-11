#!/usr/bin/env python3
"""Build every generated document of the ASMH detailed-design package from tools/source-data.
Order: python3 tools/gen_schemas.py 05-contracts/schemas; python3 tools/gen_openapi.py 05-contracts;
       python3 tools/validate_contracts.py --json 12-validation-report.json --md 12-validation-report.md;
       python3 tools/build_docs.py
Never edit generated .md files; edit the YAML and docs/*.md sources."""
import yaml, glob, csv, os, json, re, shutil, sys
from collections import Counter, defaultdict
VERSION = "1.0.0-draft.6"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "tools", "source-data"); CON = os.path.join(SRC, "contracts"); DOCS = os.path.join(SRC, "docs")
OUT = ROOT; K = os.path.join(OUT, "05-contracts")
y = lambda p: yaml.safe_load(open(p))
A = y(f"{SRC}/anchors.yaml")
R = []
for f in sorted(glob.glob(f"{SRC}/reqs*.yaml")): R += y(f)
import amendments as _AM; _AM_MISSING = _AM.apply(R, SRC)      # draft.6: fidelity-card amendments applied to the requirement text
COMP = y(f"{SRC}/components.yaml"); Cid = {c['id']: c for c in COMP}
P = y(f"{SRC}/papers.yaml"); COV = y(f"{SRC}/research-coverage.yaml")["papers"]
B = y(f"{SRC}/backlog.yaml"); FND = y(f"{SRC}/findings.yaml")["findings"]
SM = y(f"{CON}/state-machines.yaml"); TZ = y(f"{CON}/trust-zones.yaml")
K1OPS = y(f"{CON}/k1-operations.yaml"); PK = y(f"{CON}/proposal-kinds.yaml")
story_of = defaultdict(list); story_phase = {}
for ph in B['phases']:
    for e in ph['epics']:
        for s in e['stories']:
            story_phase[s['id']] = ph['phase']
            for r in s['reqs']: story_of[r].append(s['id'])
esc = lambda s: str(s).replace("|", "\\|").replace("\n", " ")
AREAS = [("FR-CP", "Control plane and durable execution"), ("FR-SM", "State machines"), ("FR-TG", "Task graph, planning and scheduling"), ("FR-POL", "Policy engine and approvals"), ("FR-RT", "Runtime contract and workers"), ("FR-MR", "Model router"), ("FR-RQ", "Requirements, discovery and constraints"), ("FR-RU", "Repository understanding"), ("FR-RS", "Risk-based research"), ("FR-AC", "Architecture and contracts"), ("FR-CX", "Context manager"), ("FR-VR", "Independent verification"), ("FR-GT", "Gates, approvals and waivers"), ("FR-RL", "Release pipeline, supply chain and provenance"), ("FR-OP", "Operations"), ("FR-DT", "Digital thread and data"), ("FR-IN", "Integrations and interfaces"), ("FR-KN", "Organisational knowledge and memory"), ("FR-AD", "Adaptive workflow and profiles"), ("FR-EV", "Evaluation"), ("NFR-SE", "Security"), ("NFR-PR", "Privacy and information lifecycle"), ("NFR-RE", "Reliability"), ("NFR-PF", "Performance"), ("NFR-AU", "Auditability"), ("NFR-OB", "Observability"), ("NFR-PT", "Portability"), ("NFR-MT", "Maintainability and scale")]
def area(rid): return next(a for a in AREAS if rid.startswith(a[0] + "-"))
R.sort(key=lambda r: ([a[0] for a in AREAS].index(area(r['id'])[0]), int(r['id'].split('-')[-1])))
Rid = {r['id']: r for r in R}
VM = {"T": "Test", "I": "Inspection", "A": "Analysis", "D": "Demonstration"}
fl = lambda v: (v if isinstance(v, str) else ", ".join(v)) if v else ""
def fm(title, doc_id, extra=()):
    return ["---", f'title: "{title}"', f"doc_id: {doc_id}", f"version: {VERSION}", "date: 2026-12-10", "owner: Platform owner (Prateek)", "status: Draft for review (draft.6; release gates not yet passed)", *extra, "---", ""]
def write(path, text):
    p = os.path.join(OUT, path); os.makedirs(os.path.dirname(p), exist_ok=True); open(p, "w").write(text)
def stamp(t):
    """Consistent front matter on every document (draft.5): version, date, owner and status."""
    m = re.match(r"\A---\n(.*?)\n---\n", t, re.S)
    if m:
        fmx = "\n".join(l for l in m.group(1).split("\n") if not l.startswith(("date:", "owner:")))
        t = "---\n" + fmx + "\n---\n" + t[m.end():]
    t = re.sub(r"^version: .*$", f"version: {VERSION}\ndate: 2026-12-10\nowner: Platform owner (Prateek)", t, count=1, flags=re.M)
    return re.sub(r"^status: .*$", "status: Draft for review (draft.6; release gates not yet passed)", t, count=1, flags=re.M)

for f in glob.glob(f"{CON}/*.yaml"): shutil.copy(f, os.path.join(K, os.path.basename(f)))

# ---------- 01 anchors ----------
L = fm("ASMH v1.0 baseline anchors", "ASMH-ANCHORS") + ["# ASMH v1.0 baseline anchors", "",
     "Each row is one traceable statement of the frozen ASMH v1.0 master document, numbered so that every SRS requirement can point to the exact v1.0 text it implements. Anchors marked C1 to C4 are the final freeze clarifications. A-LLD anchors are the implementation details that the v1.0 approval review asked the LLD to record. The anchors paraphrase v1.0; where wording differs, the v1.0 document wins.", "",
     "| Anchor | v1.0 section | Statement | Covered by |", "|---|---|---|---|"]
cov = defaultdict(list)
for r in R:
    for a in r['tr']: cov[a].append(r['id'])
for a in A: L.append(f"| {a['id']} | {esc(a['sec'])} | {esc(a['text'])} | {', '.join(cov.get(a['id'], []))} |")
write("01-baseline-anchors.md", "\n".join(L) + "\n")
assert len(cov) == len(A), "anchor without requirement"

# ---------- 02 SRS ----------
T = []
for i, (pre, name) in enumerate(AREAS, 1):
    rs = [r for r in R if r['id'].startswith(pre + "-")]
    if not rs: continue
    T.append(f"### 3.{i} {name} ({pre})\n")
    for r in rs:
        T.append(f"**{r['id']}**. {r['t']}\n")
        rows = [("Priority", r['p']), ("MC", 'Yes' if r['mc'] else 'No'), ("Phase", r['ph']), ("Acceptance", r['ac']), ("Verification", f"{VM[r['vm']]} (AT-{r['id']})"), ("Trace (v1.0)", ", ".join(r['tr'])), ("Design", ", ".join(f"{c} {Cid[c]['name']}" for c in r['c']))]
        if r.get('k'): rows.append(("Contracts", ", ".join(r['k'])))
        if r.get('pp'): rows.append(("Research basis", "; ".join(r['pp'])))
        if r.get('f'): rows.append(("Audit finding", fl(r['f'])))
        T.append("| Attribute | Value |\n|---|---|\n" + "\n".join(f"| {k} | {esc(v)} |" for k, v in rows) + "\n")
st = ["| Measure | Count |", "|---|---|", f"| Requirements | {len(R)} |", f"| Functional / non-functional | {sum(r['id'].startswith('FR') for r in R)} / {sum(r['id'].startswith('NFR') for r in R)} |", f"| Mandatory-control requirements (MC) | {sum(bool(r['mc']) for r in R)} |", f"| Added or changed for an audit finding | {sum(1 for r in R if r.get('f'))} |"]
for k, v in sorted(Counter(r['p'] for r in R).items()): st.append(f"| Priority {k} | {v} |")
for k, v in sorted(Counter(r['ph'] for r in R).items()): st.append(f"| First delivered in phase {k} | {v} |")
for k, v in sorted(Counter(r['vm'] for r in R).items()): st.append(f"| Verified by {VM[k]} | {v} |")
st.append(f"| v1.0 anchors covered | {len(cov)} of {len(A)} |")
write("02-SRS.md", stamp(open(f"{SRC}/srs_body.md").read()).replace("{{REQUIREMENT_TABLES}}", "\n".join(T)).replace("{{REQ_STATS}}", "\n".join(st)))

# ---------- 03 HLD ----------
ct = ["| ID | Component | Plane | Sub-modules | First phase | v1.0 anchor | Main requirements |", "|---|---|---|---|---|---|---|"]
for c in COMP:
    reqs = [r['id'] for r in R if c['id'] in r['c']]
    ct.append(f"| {c['id']} | {c['name']} | {c['plane']} | {'; '.join(c['subs'])} | {c['phase']} | {c['anchor']} | {', '.join(reqs[:8])}{' …' if len(reqs) > 8 else ''} ({len(reqs)}) |")
bc = []
for c in COMP:
    rows = [(p, u[1], u[2]) for p in P for u in p['uses'] if u[0] == c['id']]
    have = {(p['id'], s) for p, s, _ in rows}
    rows += [(p, m['sec'], f"{m['m']} (LLD {', '.join(m['lld'])})") for p in P for m in COV[p['id']]['mechanisms']
             if m['status'] == 'SPECIFIED' and any(l.startswith(c['id']) for l in m['lld']) and (p['id'], m['sec']) not in have]
    if not rows: continue
    bc.append(f"**{c['id']} {c['name']}**\n\n| Paper | Paper section | What ASMH took |\n|---|---|---|")
    for p, s, u in rows: bc.append(f"| {p['id']} {esc(p['title'])} | {esc(s)} | {esc(u)} |")
    bc.append("")
bp = ["| Paper | arXiv | Read | Used in components | Mechanisms specified / cited only |", "|---|---|---|---|---|"]
for p in P:
    ms = COV[p['id']]['mechanisms']
    comps = sorted(set(u[0] for u in p['uses']) | {l[:3] for m in ms for l in m['lld'] if re.match(r"C\d\d", l)})
    bp.append(f"| {p['id']} {esc(p['title'])} | {p['arxiv']} | {esc(p['read'])} | {', '.join(comps)} | {sum(m['status'] == 'SPECIFIED' for m in ms)} / {sum(m['status'] == 'CITED_ONLY' for m in ms)} |")
zt = ["| Zone | Name | Trust | Note |", "|---|---|---|---|"] + [f"| {z} | {v['name']} | {v['trust']} | {esc(v.get('note', ''))} |" for z, v in TZ['zones'].items()]
pt = ["| Profile | Zone | Runs untrusted code | Identity | Mounts | Routes | Network | Note |", "|---|---|---|---|---|---|---|---|"]
for p in TZ['profiles']:
    pt.append(f"| `{p['id']}` | {p['zone']} | {'yes' if p.get('executes_untrusted_code') else 'no'} | `{p.get('identity')}` | {', '.join(m['store'] + ' (' + m['mode'] + ')' for m in p.get('mounts', [])) or '-'} | {', '.join(p.get('routes', [])) or '-'} | {p.get('network', '-')} | {esc(p.get('note', ''))} |")
bt = ["| Boundary | From | To | Rule |", "|---|---|---|---|"] + [f"| {b} | {v['from']} | {v['to']} | {esc(v['rule'])}{('. Run endpoints: ' + ', '.join(v['run_endpoints'])) if v.get('run_endpoints') else ''} |" for b, v in TZ['boundaries'].items()]
body = stamp(open(f"{SRC}/hld_body.md").read())
for k, v in [("COMPONENT_TABLE", ct), ("ATTRIBUTION_BY_COMPONENT", bc), ("ATTRIBUTION_BY_PAPER", bp), ("TRUST_ZONES_TABLE", zt), ("PROFILES_TABLE", pt), ("BOUNDARIES_TABLE", bt)]:
    body = body.replace("{{" + k + "}}", "\n".join(v))
write("03-HLD.md", body)

# ---------- 04 LLD, K1, K3, K6, 08 ----------
write("04-LLD.md", stamp(open(f"{DOCS}/lld.md").read()))
dirn = {"adapter_to_cp": "Adapter to control plane", "cp_to_adapter": "Adapter manager to adapter", "shim_to_cp": "Shim to control plane (B2)"}
ot = ["| Op | Direction | Request schema | Response schema | Timeout | Run endpoint |", "|---|---|---|---|---|---|"]
for o in K1OPS['operations']:
    q = lambda v: f"`{v}`" if v else "-"
    ot.append(f"| `{o['op']}` | {dirn[o['direction']]} | {q(o['request'])} | {q(o['response'])} | {o['timeout']} | {q(o['endpoint'] and '/v1/runs/{runId}/' + o['endpoint'])} |")
write("05-contracts/K1-agent-runtime-contract.md", stamp(open(f"{DOCS}/K1.md").read()).replace("{{K1_OPERATIONS_TABLE}}", "\n".join(ot)))
write("05-contracts/K3-evidence-provenance-feedback-contract.md", stamp(open(f"{DOCS}/K3.md").read()))
write("05-contracts/K6-policy-decision-contract.md", stamp(open(f"{DOCS}/K6.md").read()))
write("08-security-architecture.md", stamp(open(f"{DOCS}/security.md").read()))

# ---------- K2 ----------
L = fm("K2 State machines", "ASMH-K2", ["traces: [A-SM-01, A-SM-02, A-SM-03, A-SM-04, A-SM-05, A-SM-06, A-SM-07, A-SM-08, A-SM-09, A-SM-10, A-SM-11, A-VER-11, A-VER-14, A-VER-15]"]) + [
    "# K2 State machines", "", "The machine-readable source is `state-machines.yaml`; it is normative and drives the table tests and `tools/validate_contracts.py`. Every transition is written to the event log before it takes effect (LLD C02.2). Any transition not listed is illegal and is rejected and logged. Draft.2 adds the project lifecycle machine, task kinds and authorization rules, coupled task and run transitions, cross-machine invariants and the effect registry, and replaces the release machine with a non-circular staging then production lifecycle.", ""]
names = {"project": "Project lifecycle", "task": "Task (12 v1.0 states)", "execution_run": "ExecutionRun", "gate": "Release gate (7 v1.0 states)", "approval": "Approval", "waiver": "Waiver", "requirement": "Requirement", "side_effect_intent": "Side-effect intent", "release": "Release"}
fmtreq = lambda req: "; ".join(f"{a}: {', '.join(map(str, v)) if isinstance(v, list) else v}" for a, v in req.items()) if req else "-"
machines = [(k, m) for k, m in SM.items() if isinstance(m, dict) and "transitions" in m]
for i, (k, m) in enumerate(machines, 1):
    L.append(f"## {i}. {names.get(k, k)}\n")
    if m.get("description"): L.append(m["description"] + "\n")
    L.append(f"States: {', '.join(m['states'])}. Initial: {m['initial']}." + (f" Terminal: {', '.join(m['terminal'])}." if m.get('terminal') else "") + "\n")
    if k == "project":
        L += ["| Project state | Task kinds allowed |", "|---|---|"] + [f"| {s_} | {', '.join(ks) or '-'} |" for s_, ks in m["allowed_task_kinds"].items()] + [""]
    if k == "task":
        L.append("Task kinds: " + "; ".join(f"{g.replace('_', ' ')}: {', '.join(v)}" for g, v in m['kinds'].items()) + ".\n")
        L += ["| Rule | Authorization |", "|---|---|"] + [f"| {a_} | {esc(t_)} |" for a_, t_ in m["authorization_rules"].items()] + [""]
    if k == "approval" and m.get("kinds"): L.append(f"Approval kinds: {', '.join(m['kinds']) if isinstance(m['kinds'], list) else ', '.join(m['kinds'].keys())}.\n")
    L.append("```mermaid\nstateDiagram-v2\n  [*] --> " + m['initial'])
    seen = set()
    for t in m['transitions']:
        for f in t['from']:
            if f == "*" or (f, t['to']) in seen: continue
            seen.add((f, t['to'])); L.append(f"  {f} --> {t['to']}: {t['id']}")
    L.append("```\n")
    L.append("| ID | From | To | Trigger | Guard | Requires | Couples | Effects |\n|---|---|---|---|---|---|---|---|")
    for t in m['transitions']:
        cp = ", ".join(t.get('couples', [])) + (f" (alone: {t['alone']}{' with ' + ', '.join(t['alone_partners']) if t.get('alone_partners') else ''})" if t.get('alone') else "")
        L.append(f"| {t['id']} | {', '.join(t['from'])} | {t['to']} | {esc(t['trigger'])} | {esc(t.get('guard') or '-')} | {esc(fmtreq(t.get('requires')))} | {cp or '-'} | {esc(', '.join(t.get('effects', [])) or '-')} |")
    L.append("")
n = len(machines) + 1
L += [f"## {n}. Coupled transitions\n", esc(SM["couplings_note"]) + "\n", "| Task transition | Run transitions it commits with |", "|---|---|"]
L += [f"| {t['id']} {', '.join(t['from'])} → {t['to']} | {', '.join(t['couples'])} |" for t in SM["task"]["transitions"] if t.get("couples")]
L += ["", f"## {n + 1}. Cross-machine invariants\n", "Checked over the reachable product state space by `validate_contracts.py` (CHK-02 task and run, CHK-10 effects, CHK-11 release).", "", "| ID | Invariant |", "|---|---|"]
L += [f"| {v['id']} | {esc(v['text'])} |" for v in sorted(SM["invariants"], key=lambda v: int(v["id"].split("-")[1]))]
L += ["", f"## {n + 2}. Effect registry\n", "A transition only records effects. `in_txn` effects are written in the transition's own transaction; `outbox` effects are dispatched after commit by the outbox dispatcher (LLD C02.8). Exactly one module owns each effect, and only `intent.execute`, run by the side-effect executor, touches an external system.", "", "| Effect | Timing | Owner | Idempotency | External | Single site | Note |", "|---|---|---|---|---|---|---|"]
L += [f"| `{e}` | {v['timing']} | {v['owner']} | {v['idempotency']} | {'yes' if v.get('external') else 'no'} | {'yes' if v.get('single_site') else '-'} | {esc(v.get('note', ''))} |" for e, v in SM["effect_registry"].items()]
write("05-contracts/K2-state-machines.md", "\n".join(L) + "\n")

# ---------- K4 ----------
oa = y(os.path.join(K, "openapi.yaml"))
L = fm("K4 Control-plane API", "ASMH-K4", ["traces: [A-CMP-01, A-PRN-1, A-SM-09, A-ARC-3, A-ARC-6]"]) + ["# K4 Control-plane API", "",
     "The normative definition is `openapi.yaml` (OpenAPI 3.1, generated by `tools/gen_openapi.py`). Human request bodies reference the request schemas in `schemas/api/`, never entity schemas, and run endpoints reference the runtime schemas. Every operation declares `x-asmh-permission`: principal (human or run), roles, scope, whether it mutates, and any separation-of-duties or record-derived role rule. Every mutating call carries an `Idempotency-Key`. Errors are RFC 9457 problem details: 409 for a stale version, binds digest or fencing token, 412 for an illegal transition, 503 when failing closed. Human endpoints use OIDC; run endpoints accept only the run's own token bound to its current fencing token, and a run token is refused everywhere else (FR-POL-10, FR-SM-03). `validate_contracts.py` CHK-03 checks all of this.", ""]
ops = [(pth, m, o) for pth, d in oa['paths'].items() for m, o in d.items() if m in ("get", "post", "put", "patch", "delete")]
L += [f"Roles: {', '.join(oa.get('x-asmh-roles', []))}. {len(oa['paths'])} paths, {len(ops)} operations.", "", "| Method | Path | Purpose | Principal | Roles | Rules | Request body |", "|---|---|---|---|---|---|---|"]
for pth, m, o in ops:
    pm = o.get('x-asmh-permission', {})
    rules = ", ".join(x for x in ["Idempotency-Key" if pm.get('mutating') else "", "SoD" if pm.get('separation_of_duties') else "", f"role from record `{pm['role_from_record']}`" if pm.get('role_from_record') else "", "fencing" if pm.get('fencing') else ""] if x)
    rb = (o.get('requestBody') or {}).get('content', {}).get('application/json', {}).get('schema', {}).get('$ref')
    roles = pm.get('roles', []); roles = "any project role" if len(roles) >= 9 else ", ".join(roles)
    L.append(f"| {m.upper()} | `{pth}` | {esc(o.get('summary', ''))} | {pm.get('principal', '?')} | {roles or '-'} | {rules or '-'} | {('`' + rb + '`') if rb else '-'} |")
write("05-contracts/K4-control-plane-api.md", "\n".join(L) + "\n")

# ---------- K5 ----------
sroot = os.path.join(K, "schemas"); groups = defaultdict(list)
for pth in sorted(glob.glob(f"{sroot}/**/*.json", recursive=True)):
    rel = os.path.relpath(pth, sroot); groups[os.path.dirname(rel) or "."].append((rel, json.load(open(pth))))
gname = {".": "Common definitions", "entities": "Entities (v1.0 data model, unchanged)", "artifacts": "Typed engineering records (stored as Artifact kind TYPED_RECORD)", "events": "Events, proposals and side-effect intents", "proposals": "Proposal bodies (one per proposal kind)", "runtime": "Runtime messages (K1)", "policy": "Policy messages (K6)", "api": "API request bodies (K4)"}
L = fm("K5 Artifact, event and message schemas", "ASMH-K5", ["traces: [A-DM-01, A-DM-02, A-ARC-8, A-LLD-07]"]) + ["# K5 Artifact, event and message schemas", "",
     f"{sum(len(v) for v in groups.values())} JSON Schema 2020-12 files under `schemas/`, generated by `tools/gen_schemas.py`. They are normative: the control plane validates every write, proposal, runtime message, policy message and API request against them and rejects invalid input without repair (A-ARC-8). Conditional `if`/`then` rules carry the cross-field constraints; for example a policy decision carries only the payload of its own verb, a FAILED run result needs a failure class, a deploy intent needs a release, and a COMPLETE coverage report has no gaps. `validate_contracts.py` (CHK-00 and CHK-04) checks every schema against the metaschema, generates a valid instance of each, and runs positive and negative cases for every conditional rule.", "",
     "Typed engineering records add no database tables: each is an Artifact of kind TYPED_RECORD whose `artifact_schema` names its schema below (LLD-0.5). The v1.0 entity set is unchanged.", ""]
for g in [".", "entities", "artifacts", "events", "proposals", "runtime", "policy", "api"] + sorted(set(groups) - set(gname)):
    if g not in groups: continue
    L += [f"## {gname.get(g, g)} ({len(groups[g])})", "", "| File | Title | Description |", "|---|---|---|"]
    L += [f"| `schemas/{rel}` | {esc(s.get('title', ''))} | {esc(s.get('description', ''))} |" for rel, s in groups[g]] + [""]
L += ["## Proposal kinds", "", "Source `proposal-kinds.yaml`. The control plane rejects a proposal whose role or task kind is not listed (K6 section 7).", "", "| Kind | Roles | Task kinds | Commits |", "|---|---|---|---|"]
L += [f"| `{k}` | {', '.join(v['roles'])} | {', '.join(v['task_kinds'])} | {esc(v['commits'])} |" for k, v in PK["kinds"].items()]
write("05-contracts/K5-schemas.md", "\n".join(L) + "\n")

# ---------- 06 backlog ----------
L = fm("ASMH v1.0 implementation backlog", "ASMH-BACKLOG") + ["# ASMH v1.0 implementation backlog", "",
     "Epics and stories per roadmap phase; the nine-phase roadmap of v1.0 is unchanged. Each phase has three separate exit checks. **Mandatory acceptance**: every mandatory control delivered so far passes its security and correctness tests; it is never waived or traded. **Functional acceptance**: the phase's must-have capabilities work end to end. **Optimisation target**: an economic or functional comparison run with the same mandatory controls active in every configuration, baselines included; if it fails, only that phase's optimisable capabilities may be removed or reworked. `validate_contracts.py` CHK-06 checks that every requirement's phase equals the phase of its earliest story and that prerequisites point backwards. Phases 0 and 1 are sprint-ready; later phases are refined at phase start. Sizes: S up to 2 days, M up to 1 week, L up to 2 weeks.", ""]
tot = Counter()
for ph in B['phases']:
    L += [f"## Phase {ph['phase']}: {ph['name']}\n", f"* **Mandatory acceptance:** {ph['mandatory_acceptance']}\n* **Functional acceptance:** {ph['functional_acceptance']}\n* **Optimisation target:** {ph['optimisation_target']}\n"]
    for e in ph['epics']:
        L += [f"### {e['id']} {e['name']}\n", "| Story | Size | Title | Requirements | Prerequisites | Acceptance |", "|---|---|---|---|---|---|"]
        for s in e['stories']:
            tot[s['size']] += 1
            L.append(f"| {s['id']} | {s['size']} | {esc(s['title'])} | {', '.join(s['reqs'])} | {', '.join(s.get('prereqs', [])) or '-'} | {esc(s['ac'])} |")
        L.append("")
L.append(f"Totals: {sum(tot.values())} stories ({', '.join(f'{k} {v}' for k, v in sorted(tot.items()))}).")
write("06-backlog.md", "\n".join(L) + "\n")

# ---------- 07 RTM ----------
lldsec = defaultdict(list)
for m in re.finditer(r"^###+ (C\d\d\.\d+)\b([^\n]*)", open(f"{DOCS}/lld.md").read(), re.M):
    for rid in re.findall(r"(?:FR|NFR)-[A-Z]+-\d+", m.group(2)): lldsec[rid].append(m.group(1))
rows = []
for r in R:
    rows.append({"req_id": r['id'], "requirement": r['t'], "priority": r['p'], "mc": "Yes" if r['mc'] else "No", "phase": r['ph'], "v1_anchors": " ".join(r['tr']), "hld": " ".join(r['c']),
                 "lld": " ".join(lldsec.get(r['id']) or [f"LLD-{c}" for c in r['c']]), "contracts": " ".join(r.get('k', [])), "stories": " ".join(story_of.get(r['id'], [])),
                 "research": "; ".join(r.get('pp', [])), "verification": VM[r['vm']], "test_id": "AT-" + r['id'], "audit_finding": fl(r.get('f')).replace(", ", " "), "code": "", "evidence": "", "status": "Designed"})
with open(os.path.join(OUT, "07-rtm.csv"), "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0].keys())); w.writeheader(); w.writerows(rows)
L = fm("ASMH v1.0 requirements traceability matrix", "ASMH-RTM") + ["# ASMH v1.0 requirements traceability matrix", "",
     "The matrix links each SRS requirement back to the v1.0 anchors it implements and forward to design, contracts, backlog stories and its acceptance test. The LLD column names the exact LLD section where a section heading cites the requirement, otherwise the component's LLD chapter. The `code` and `evidence` columns stay empty until implementation. The machine-readable copy is `07-rtm.csv`; `validate_contracts.py` CHK-06, CHK-07 and CHK-09 check every link.", "",
     "## 1. Automated coverage checks", "",
     f"* v1.0 anchors covered by at least one requirement: **{len(cov)} of {len(A)}**",
     f"* Requirements with an HLD component and LLD chapter: **{sum(bool(r['c']) for r in R)} of {len(R)}**",
     f"* Requirements with at least one backlog story: **{sum(r['id'] in story_of for r in R)} of {len(R)}**",
     f"* Requirements whose phase equals their earliest story's phase: **{sum(1 for r in R if r['id'] in story_of and min(story_phase[s] for s in story_of[r['id']]) == r['ph'])} of {len(R)}**",
     f"* Requirements with an acceptance test (id, pass condition, method): **{len(R)} of {len(R)}**", "",
     "## 2. Forward trace (requirement to design, contract, story, test)", "",
     "| Req | MC | Ph | v1.0 anchors | HLD | LLD | Contracts | Stories | Test | Finding |", "|---|---|---|---|---|---|---|---|---|---|"]
L += [f"| {x['req_id']} | {x['mc']} | {x['phase']} | {x['v1_anchors']} | {x['hld']} | {x['lld']} | {x['contracts'] or '-'} | {x['stories']} | {x['test_id']} | {x['audit_finding'] or '-'} |" for x in rows]
L += ["", "## 3. Backward trace (v1.0 anchor to requirements)", "", "| Anchor | Statement | Requirements |", "|---|---|---|"]
L += [f"| {a['id']} | {esc(a['text'][:140])}{'…' if len(a['text']) > 140 else ''} | {', '.join(cov[a['id']])} |" for a in A]
L += ["", "## 4. Detailed-design deliverables of v1.0 and where they are", "", "| v1.0 deliverable | This package |", "|---|---|",
      "| Software Requirements Specification | `02-SRS.md` |", "| High-Level Design | `03-HLD.md` |", "| Low-Level Design | `04-LLD.md` |",
      "| API and artifact schemas | `05-contracts/K4`, `K5`, `schemas/`, `openapi.yaml` |",
      "| Agent contracts | `05-contracts/K1` (runtime), HLD 4.2 (roles), LLD C11 (adapters and tool allowlists), `proposal-kinds.yaml`, `K6` (decision policies) |",
      "| Security architecture | `08-security-architecture.md`, trust zones (HLD 5, `trust-zones.yaml`), LLD C19, K3, K6 |",
      "| Verification architecture | `05-contracts/K3`, `K2` gate and release machines, `gates.yaml`, LLD C13 and C14 |",
      "| Evaluation specifications | LLD C17, SRS FR-EV, `eval-manifest` schema; corpus is stories S0.3.x |",
      "| Implementation backlog | `06-backlog.md` |", "| Acceptance tests | `09-acceptance-tests.md` |",
      "| Deployment design | HLD 8 and `08-security-architecture.md` |", "| Requirements traceability matrix | This document and `07-rtm.csv` |",
      "| Research coverage | `10-research-coverage.md` |", "| Audit closure and validation | `11-finding-closure.md`, `12-validation-report.md`, `14-g-closure.md`, `15-h-closure.md`, `17-j-closure.md` |", "| Open-risk register | `18-open-risk-register.md` |", "| Research fidelity matrix (draft.6) | `20-fidelity-matrix.md` |", "| Verification and evaluation specification | `21-verification-evaluation-spec.md` |", "| Review corrections K01-K12 closure | `22-k-closure.md` |", "| Architecture regression report (draft.4, draft.5, draft.6) | `23-regression-report.md` |", "| Vertical-slice validation plans | `24-vertical-slices.md` |", "| Formal models (J08) | `tools/formal/` and `13-simulation-report.md` |", "| Standards applicability (platform and products) | `16-standards-applicability.md` |", "| Executable contract simulation | `13-simulation-report.md` (CONTRACT_TESTED, not runtime) |"]
write("07-RTM.md", "\n".join(L) + "\n")

# ---------- 09 acceptance tests ----------
L = fm("ASMH v1.0 acceptance-test catalogue", "ASMH-AT") + ["# Acceptance-test catalogue", "",
     "One acceptance test per requirement. The pass condition is the requirement's acceptance criterion and the method is its verification method; the test is written and first run with the stories listed. Every mandatory-control requirement is verified by test (CHK-08).", "",
     "| Test | MC | Phase | Stories | Method | Pass condition |", "|---|---|---|---|---|---|"]
L += [f"| AT-{r['id']} | {'Yes' if r['mc'] else 'No'} | {r['ph']} | {', '.join(story_of.get(r['id'], []))} | {VM[r['vm']]} | {esc(r['ac'])} |" for r in R]
write("09-acceptance-tests.md", "\n".join(L) + "\n")

# ---------- 10 research coverage ----------
L = fm("ASMH v1.0 research coverage matrix", "ASMH-RCM") + ["# Research coverage matrix (26 papers)", "",
     "For each paper of the v1.0 research map: its contribution, every mechanism ASMH uses with the paper section, and where that mechanism is specified: SRS requirement, HLD component, LLD section, contract or schema, backlog stories and acceptance tests. Draft.3 status ladder: **SPECIFIED** means the mechanism is designed end to end (requirement, LLD, contract, story, acceptance test). **CONTRACT_TESTED** means it is also executed by the reference kernel (`tools/asmh_ref`) and the listed executable checks pass (document 13). **IMPLEMENTED** and **RUNTIME_VERIFIED** need product code and a real runtime run; none exists yet, so both counts are zero. **DEFERRED** names a later phase. **CITED_ONLY** means the paper supports a value or a choice but no mechanism is built from it, so it does not count as implemented. Techniques ASMH deliberately does not adopt are listed with the reason. Source: `tools/source-data/research-coverage.yaml`, checked by `validate_contracts.py` CHK-09.", ""]
STS = ["SPECIFIED", "CONTRACT_TESTED", "IMPLEMENTED", "RUNTIME_VERIFIED", "DEFERRED", "CITED_ONLY"]
summ = ["| Paper | " + " | ".join(x.replace("_", " ").title() for x in STS) + " | Not adopted |", "|---" * (len(STS) + 2) + "|"]; tot_s = defaultdict(int); tx = 0
for p in P:
    cv = COV[p['id']]; ms = cv['mechanisms']; x_ = len(cv.get('excluded') or []); tx += x_
    cnt = [sum(m['status'] == st for m in ms) for st in STS]
    for st, c_ in zip(STS, cnt): tot_s[st] += c_
    summ.append(f"| {p['id']} {esc(p['title'])} | " + " | ".join(map(str, cnt)) + f" | {x_} |")
L += ["## Summary", ""] + summ + [f"| **Total ({len(P)} papers)** | " + " | ".join(f"**{tot_s[st]}**" for st in STS) + f" | **{tx}** |", ""]
for p in P:
    cv = COV[p['id']]
    L += [f"## {p['id']} {p['title']} (arXiv {p['arxiv']})", "", f"Contribution: {cv['contribution']} Read: {p['read']}.", "",
          "| Mechanism | Paper section | SRS | HLD | LLD | Contract | Stories | Acceptance tests | Executable checks | Status |", "|---|---|---|---|---|---|---|---|---|---|"]
    for m in cv['mechanisms']:
        hld = sorted({l[:3] for l in m['lld'] if re.match(r"C\d\d", l)} | {c for q in m['srs'] for c in Rid[q]['c']})
        sts = sorted({s for q in m['srs'] for s in story_of.get(q, [])})
        L.append(f"| {esc(m['m'])} | {esc(m['sec'])} | {', '.join(m['srs'])} | {', '.join(hld)} | {', '.join(m['lld'])} | {', '.join(k.replace('schema:', '') for k in m['k'])} | {', '.join(sts)} | {', '.join('AT-' + q for q in m['srs'])} | {', '.join(m.get('tests', [])) or '-'} | {m['status']} |")
    if cv.get('excluded'): L += ["", "Not adopted:", ""] + [f"* {x['t']}: {x['why']}" for x in cv['excluded']]
    L.append("")
write("10-research-coverage.md", "\n".join(L) + "\n")

# ---------- 11 finding closure ----------
vp = os.path.join(OUT, "12-validation-report.json"); vres = json.load(open(vp)) if os.path.exists(vp) else {}
nts = defaultdict(list)
for x in vres.get("negative_tests", []): nts[x["finding"]].append(x["id"] + ("" if x["detected"] else " (NOT detected)"))
L = fm("Audit finding closure (25 items)", "ASMH-CLOSURE") + ["# Audit finding closure", "",
     f"How draft.2 closes each item of the independent audit's correction register. Each negative test mutates the draft.2 model to reintroduce the defect, and `validate_contracts.py` must detect it; all {sum(len(v) for v in nts.values())} were detected in the run recorded in `12-validation-report.md`." if vres.get("ok") else "Validation results missing or failing; see `12-validation-report.md`.", "",
     f"Closed: {sum(f['status'] == 'CLOSED' for f in FND)}. Closed with a recorded deferral: {sum(f['status'] == 'CLOSED_WITH_DEFERRAL' for f in FND)}. Open: {sum(f['status'] not in ('CLOSED', 'CLOSED_WITH_DEFERRAL') for f in FND)}.", "",
     "## Summary", "", "| ID | Priority | Finding | Status | Negative tests |", "|---|---|---|---|---|"]
L += [f"| {f['id']} | {f['p']} | {esc(f['title'])} | {f['status']} | {', '.join(nts.get(f['id'], [])) or '-'} |" for f in FND]
L += ["", "## Detail", ""]
for f in FND:
    L += [f"### {f['id']} {f['title']} ({f['p']}, {f['status']})", "", "| Item | Detail |", "|---|---|",
          f"| What changed | {esc(f['fix'])} |", f"| Where | {esc('; '.join(f['where']))} |", f"| Review round | {esc(f.get('review_round') or 'No gap found by the reviewer beyond the general points.')} |", f"| Requirements | {', '.join(f['reqs'])} |",
          f"| LLD sections | {', '.join(f['lld'])} |", f"| Negative tests | {', '.join(nts.get(f['id'], [])) or '-'} |", f"| Residual | {esc(f.get('residual') or 'None.')} |", ""]
write("11-finding-closure.md", "\n".join(L) + "\n")
# ---------- 13 simulation report: front matter; 14 second-audit (G01-G22) closure ----------
sp = os.path.join(OUT, "13-simulation-report.json"); sres = json.load(open(sp)) if os.path.exists(sp) else {}
sm_ = os.path.join(OUT, "13-simulation-report.md")
if os.path.exists(sm_):
    t = open(sm_).read()
    if not t.startswith("---"): open(sm_, "w").write("\n".join(fm("Executable contract simulation report", "ASMH-SIMULATION")) + t)
FG = y(f"{SRC}/findings-g.yaml")["findings"]
REF = os.path.join(ROOT, "tools", "asmh_ref")
case_of = {}
for fn in ("negatives.py", "lifecycle.py"):
    for m_ in re.finditer(r'^def (\w+)\(root\):.*?Case\("([^"]+)"\)', open(os.path.join(REF, fn)).read(), re.M | re.S): case_of[m_.group(1)] = m_.group(2)
ntres = {x["id"]: x["detected"] for x in vres.get("negative_tests", [])}
ceres = {x["id"]: x for x in sres.get("counterexamples", [])}
vres_ = {x["variant"]: x["pass"] for x in sres.get("variants", [])}
pres = {x["property"]: x["pass"] for x in sres.get("properties", [])}
cxres = {x["id"]: x for x in sres.get("reviewer_counterexamples", [])}
FGD = y(f"{SRC}/findings-g.yaml")
def result(t):
    if t.startswith("NT-"): r = ntres.get(t); return "detected" if r else ("NOT detected" if r is False else "not run")
    if t.startswith(("CX-", "RX2-", "RX3-", "RX4-", "RX5-", "RX6-")): r = cxres.get(t); return ("rejected" if r["pass"] else "ACCEPTED (FAIL)") if r else "not run"
    if t.startswith("CE-"): r = ceres.get(t); return ("rejected; positive control accepted" if r["closed"] else "FAILED") if r else "not run"
    if t.startswith("SR-"):
        rows = [x for x in sres.get("rule_tests", []) if x["rule"] == t] + [x for x in sres.get("counterexamples", []) if t in str(x.get("draft3_rejected_by"))]
        if rows: ok = all(x.get("pass", x.get("closed")) for x in rows); return f"{len(rows)} rule test(s) {'pass' if ok else 'FAIL'}"
        return "exercised by the main scenario and variants: " + ("pass" if sres.get("pass") else "FAIL")
    if t.startswith("variant:") or t.startswith("excursion:"):
        n = case_of.get(t.split(":", 1)[1]); r = vres_.get(n); return f"'{n}' " + ("pass" if r else "FAIL" if r is False else "not run")
    if t.startswith("property:"): r = pres.get(t[9:]); return "pass" if r else "FAIL" if r is False else "not run"
    if t.startswith("scenario:"): return "main scenario stage " + t[9:] + ": " + ("pass" if sres.get("main", {}).get("pass") else "FAIL")
    return "unknown"
allres = {f["id"]: {t: result(t) for t in f["tests"]} for f in FG}
bad = {g: [t for t, r in v.items() if any(w in r for w in ("FAIL", "NOT", "not run", "unknown"))] for g, v in allres.items()}
L = fm("Second audit closure (G01-G22)", "ASMH-G-CLOSURE") + ["# Second audit closure (G01 to G22)", "",
     "For each item of the second audit register: our check of the claim against draft.2, what draft.3 changed, where, and the executable tests with the result observed in this build (documents 12 and 13). An item counts as closed only when every listed test exists and passes; CHK-09 refuses a closure with no executable test. **All results are CONTRACT_TESTED on the reference kernel; none is RUNTIME_VERIFIED**, because there is no product runtime yet. Runtime verification is the acceptance test of each named story.", "",
     f"Items: {len(FG)}. Verdict VALID: {sum(f['verdict'] == 'VALID' for f in FG)}, PARTLY_VALID: {sum(f['verdict'] == 'PARTLY_VALID' for f in FG)}. Closed and contract-tested with every test passing: {sum(f['status'] == 'CLOSED_CONTRACT_TESTED' and not bad[f['id']] for f in FG)}. Items with a failing or missing test: {sum(bool(bad[f['id']]) for f in FG)}.", "",
     "## Summary", "", "| ID | Priority | Finding | Our verdict | Status | Requirements | Tests passing |", "|---|---|---|---|---|---|---|"]
FHD = y(f"{SRC}/findings-h.yaml"); reopened = defaultdict(list)
for h in FHD["findings"]:
    for g in h.get("reopens", []): reopened[g].append(h["id"])
L[L.index("## Summary"):L.index("## Summary")] = ["## Correction to the draft.3 version of this document", "",
     "Draft.3 listed every item below as CLOSED_CONTRACT_TESTED. That overstated the position. The last independent review of draft.3 (round 6) rated 19 items COVERED and 3 PARTIAL (G06, G15, G19), and its fixes were never re-reviewed. The independent draft.3 audit then reproduced defects in the same areas as the items marked **reopened** below (H findings in document 15). Status here now means: closed by our own executable tests in this build; whether an independent reviewer agrees is reported in document 15.", ""]
L += [f"| {f['id']} | {f['p']} | {esc(f['title'])} | {f['verdict']} | {(f['status'] if not bad[f['id']] else 'OPEN (test failing)') + (' (reopened by ' + ', '.join(reopened[f['id']]) + ' and re-fixed in draft.4)' if reopened.get(f['id']) else '')} | {', '.join(f['reqs'])} | {len(f['tests']) - len(bad[f['id']])}/{len(f['tests'])} |" for f in FG]
L += ["", "## Independent review rounds", "",
      "After the first draft.3 build, an independent reviewer that had not seen our reasoning checked every G item and sub-bullet and attacked the kernel with its own cases. Its cases are kept unchanged in intent as regression tests in `tools/asmh_ref/reviewer_counterexamples.py`; the validator (CHK-17) and the simulation run them on every build.", "",
      "| Round | Reviewer | Verdict | Summary | Action |", "|---|---|---|---|---|"]
L += [f"| {r['round']} | {esc(r['reviewer'])} | {r['verdict']} | {esc(r['summary'])} | {esc(r['action'])} |" for r in FGD.get("review_rounds", [])]
L += ["", "| Attack case | What it tried | Expected | Result in this build |", "|---|---|---|---|"]
L += [f"| {x['id']} | {esc(x['case'])} | {esc(x['expected'])} | {'rejected' if x['pass'] else 'ACCEPTED (FAIL)'} |" for x in sres.get("reviewer_counterexamples", [])]
L += ["", "## Detail", ""]
for f in FG:
    L += [f"### {f['id']} {f['title']} ({f['p']})", "", "| Item | Detail |", "|---|---|",
          f"| Our check of the claim | {f['verdict']}. {esc(f['check'])} |", f"| What changed | {esc(f['fix'])} |", f"| Where | {esc('; '.join(f['where']))} |",
          f"| Requirements | {', '.join(f['reqs'])} |", f"| LLD sections | {', '.join(f['lld'])} |",
          f"| Executable tests and results | {'; '.join(f'{t}: {r}' for t, r in allres[f['id']].items())} |", f"| Residual | {esc(f.get('residual') or 'None.')} |", ""]
write("14-g-closure.md", "\n".join(L) + "\n")

# ---------- 15 H closure (independent draft.3 audit) ----------
a7 = {x["id"]: x for x in sres.get("audit7_counterexamples", [])}
r7 = {x["id"]: x for x in sres.get("review7_attacks", []) + sres.get("review8_attacks", []) + sres.get("review9_attacks", []) + sres.get("review10_attacks", [])}
fa_ = {x["id"]: x for x in sres.get("final_audit_cases", [])}
def hres(t):
    if t.startswith("AU7-"): r = a7.get(t); return (("rejected" if r["polarity"] == "NEGATIVE" else "accepted") if r["pass"] else "FAIL") if r else "not run"
    if t.startswith(("RV7-", "RV8-", "RV9-", "RV10-")): r = r7.get(t); return (("refused" if r["kind"] == "ATTACK" else "recorded (information)") if r["pass"] else "FAIL (bypass)") if r else "not run"
    if t.startswith("FA-"): r = fa_.get(t); return (("refused" if r["polarity"] == "NEGATIVE" else "accepted") if r["pass"] else "FAIL") if r else "not run"
    if t.startswith("STR-"):
        rs = [x for x in sres.get("structural", []) if x["id"] == t or x["id"].startswith(t + "-")]
        return ("pass" if all(x["pass"] for x in rs) else "FAIL") if rs else "not run"
    return result(t)
FH = FHD["findings"]
hbad = {f["id"]: [t for t in f["tests"] if any(w in hres(t) for w in ("FAIL", "NOT", "not run", "unknown"))] for f in FH}
L = fm("Independent draft.3 audit closure (H01-H24)", "ASMH-H-CLOSURE") + ["# Independent draft.3 audit closure (H01 to H24)", "",
     "Source: " + FHD["source"] + ". For each item: our check (we re-ran H01 to H09 on the unchanged draft.3 kernel before changing anything), the change, where it is, requirement, LLD section, story, tests with the result observed in this build, test scope, residual risk and phase.", "",
     "Test scope: SPECIFIED (text, requirement and story only), SEMANTIC_TESTED (the rule function alone), FULL_KERNEL_CONTRACT_TESTED (at least one negative case goes through `submit`, a controller operation or a guarded transition of the reference kernel). Status CLOSED_KERNEL_TESTED or CLOSED_SEMANTIC_TESTED follows the scope. Nothing is IMPLEMENTED or RUNTIME_VERIFIED: there is no product runtime yet. RV7-*, RV8-* and RV9-* tests are the round 7, 8 and 9 reviewers' own attack cases, kept as regression tests.", "",
     f"Items: {len(FH)}. VALID {sum(f['verdict'] == 'VALID' for f in FH)}, PARTLY_VALID {sum(f['verdict'] == 'PARTLY_VALID' for f in FH)}, NOT_VALID {sum(f['verdict'] == 'NOT_VALID' for f in FH)}. Closed with every test passing: {sum(f['status'].startswith('CLOSED_') and not hbad[f['id']] for f in FH)} (H01 to H11: {sum(f['status'] == 'CLOSED_KERNEL_TESTED' and not hbad[f['id']] for f in FH)} through the kernel, {sum(f['status'] == 'CLOSED_SEMANTIC_TESTED' and not hbad[f['id']] for f in FH)} at the rule function only). Specified only: {sum(f['status'] == 'SPECIFIED' for f in FH)}. Open and planned: {sum(f['status'] == 'OPEN_PLANNED' for f in FH)}. CLOSED_* means every listed test passes in this build; it is not a reviewer sign-off. The review rounds below give each reviewer verdict exactly.", "",
     "## What the draft.3 report overstated or got wrong", "", "| Draft.3 claim | What was actually true |", "|---|---|"]
L += [f"| {esc(c['claim'])} | {esc(c['truth'])} |" for c in FHD["draft3_corrections"]]
L += ["", "## Summary", "", "Independent review column: the last independent rating of the item. \"Round 10 PARTIAL, fixed after\" means the reviewer found a bypass, we fixed it and the reviewer's own case now passes, but no independent reviewer has checked the fix.", "",
      "| ID | Priority | Finding | Our verdict | Status | Independent review | Test scope | Requirements | Tests passing | Reopens |", "|---|---|---|---|---|---|---|---|---|---|"]
_rv = lambda f: ("Round 10 PARTIAL, fixed after (not re-reviewed)" if f.get("review_note") else "Round 10 COVERED (as planned)" if f["id"] == "H24"
                 else "Round 10 COVERED (as specified)" if f["id"] >= "H12" else "Round 10 COVERED")
L += [f"| {f['id']} | {f['p']} | {esc(f['title'])} | {f['verdict']} | {f['status'] if not hbad[f['id']] else 'OPEN (test failing)'} | {_rv(f)} | {f['test_scope']} | {', '.join(f['reqs'])} | {len(f['tests']) - len(hbad[f['id']])}/{len(f['tests'])} | {', '.join(f.get('reopens') or []) or '-'} |" for f in FH]
L += ["", "## Independent final review", "", "Each round's verdict is recorded exactly as the reviewer gave it. A REJECT is followed by fixes and a new round with a fresh reviewer.", "", "| Round | Reviewer | Verdict | Summary | Our response |", "|---|---|---|---|---|"]
L += [f"| {r['round']} | {esc(r['reviewer'])} | {r['verdict']} | {esc(r['summary'])} | {esc(r.get('our_response') or r.get('action') or '')} |" for r in FHD.get("review_rounds", [])] or ["| - | - | not yet run | - | - |"]
for r in FHD.get("review_rounds", []):
    if r.get("ratings"):
        L += ["", f"Round {r['round']} ratings, as given by the reviewer (before our fixes): " + "; ".join(f"{k}: {v}" for k, v in r["ratings"].items()) + "."]
rc = FHD.get("root_cause")
if rc:
    L += ["", "## Why the review rounds kept finding bypasses, and the structural fix", "", esc(rc["summary"]), "",
          "| Type | Examples from rounds 7 to 9 | Structural fix | Tests (result in this build) |", "|---|---|---|---|"]
    L += [f"| {esc(x['type'])} | {esc(x['examples'])} | {esc(x['fix'])} | {'; '.join(f'{t}: {hres(t)}' for t in x['tests'])} |" for x in rc["types"]]
    L += ["", "Found while building the structural fix: " + esc(rc["found"]), "", "Limits: " + esc(rc["limits"])]
L += ["", "## Detail", ""]
for f in FH:
    L += [f"### {f['id']} {f['title']} ({f['p']})", "", "| Item | Detail |", "|---|---|",
          f"| Our check | {f['verdict']}. {esc(f['check'])} |", f"| Change | {esc(f['fix'])} |", f"| Where | {esc('; '.join(f['where']))} |", f"| Paper or standard | {esc(f['basis'])} |",
          f"| Requirements | {', '.join(f['reqs'])} |", f"| LLD sections | {', '.join(f['lld'])} |", f"| Stories | {', '.join(f['stories'])} (phase {f['phase']}) |",
          *([f"| Independent review | {esc(f['review_note'])} |"] if f.get("review_note") else []),
          f"| Tests and results | {'; '.join(f'{t}: {hres(t)}' for t in f['tests']) or 'none (not executable yet)'} |", f"| Test scope / status | {f['test_scope']} / {f['status']}{' (kernel-path negatives: ' + ', '.join(f['kernel_negatives']) + ')' if f.get('kernel_negatives') else ''} |", f"| Residual risk | {esc(f['residual'])} |", ""]
write("15-h-closure.md", "\n".join(L) + "\n")
write("16-standards-applicability.md", stamp(open(f"{DOCS}/standards.md").read()))
# ---------- draft.6: fidelity matrix, verification spec, K closure, regression report, vertical slices ----------
import subprocess as _sp
_sp.run([sys.executable, os.path.join(ROOT, "tools", "build_fidelity.py")], check=True)
write("21-verification-evaluation-spec.md", stamp(open(f"{DOCS}/verification.md").read()))
_rv = os.path.join(SRC, "review6.md"); _rvt = open(_rv).read().strip() if os.path.exists(_rv) else "Not yet run."
write("22-k-closure.md", stamp(open(f"{DOCS}/k-closure.md").read().replace("{{REVIEW_RESULT}}", _rvt)))
_rt = open(os.path.join(ROOT, "work", "regression-table.md")).read()
write("23-regression-report.md", stamp(open(f"{DOCS}/regression.md").read().replace("{{REGRESSION_TABLE}}", _rt)))
write("24-vertical-slices.md", stamp(open(f"{DOCS}/slices.md").read()))
# ---------- 17 final audit (J01-J12) closure and 18 open-risk register (draft.5) ----------
FJD = y(f"{SRC}/findings-j.yaml"); FJ = FJD["findings"]
def jres(t):
    if t.startswith("formal:"):
        m = [x for x in sres.get("formal", []) if x["id"] == t[7:]]
        return ("PASS (" + str(m[0]["stats"]["states"]) + " states, " + str(sum(b["counterexample_found"] for b in m[0]["seeded_bugs"])) + "/" + str(len(m[0]["seeded_bugs"])) + " seeded faults caught)") if m and m[0]["pass"] else ("FAIL" if m else "not run")
    pool = sres.get("final_audit_cases", []) + sres.get("structural", []) + sres.get("apv_cases", []) + sres.get("review12_attacks", []) + sres.get("review13_attacks", []) + sres.get("review14_attacks", []) + sres.get("review15_attacks", []) + sres.get("review16_attacks", []) + sres.get("review17_attacks", []) + sres.get("review18_attacks", []) + sres.get("review19_attacks", []) + sres.get("review20_attacks", []) + sres.get("review21_attacks", []) + sres.get("k_cases", [])
    m = [x for x in pool if x["id"] == t]
    return ("pass" if m[0]["pass"] else "FAIL") if m else "not run"
jbad = {f["id"]: [t for t in f["tests"] if jres(t) != "pass" and not jres(t).startswith("PASS")] for f in FJ}
L = fm("Final audit closure (J01-J12)", "ASMH-J-CLOSURE") + ["# Final audit closure (J01 to J12)", "",
     "For each item of the independent final audit of draft.4: our check of the claim, what draft.5 changed, where, and the tests with the result observed in this build (documents 12 and 13). "
     "**Kernel results are FULL_KERNEL_CONTRACT_TESTED on the reference kernel, a simulation; none is IMPLEMENTED or RUNTIME_VERIFIED.** J08 is bounded model checking of abstract models. J09 to J12 are design obligations with owners, phases and acceptance evidence; J11 and J12 have not been run.", "",
     "## Reproduction on the unchanged draft.4", "", esc(FJD["reproduction"]), "",
     *(["```", *open(os.path.join(OUT, "logs", "draft4-reproduction.log")).read().strip().split("\n"), "```", ""] if os.path.exists(os.path.join(OUT, "logs", "draft4-reproduction.log")) else []),
     "## What draft.4 overstated", ""] + [f"* {esc(x)}" for x in FJD["draft4_overstatements"]] + ["",
     "## Summary", "", f"Items: {len(FJ)}. Verdict VALID {sum(f['verdict'] == 'VALID' for f in FJ)}, PARTLY_VALID {sum(f['verdict'] == 'PARTLY_VALID' for f in FJ)}. Items with a failing or missing test in this build: {sum(bool(v) for v in jbad.values())}.", "",
     "| ID | Priority | Finding | Our verdict | Status | Test scope | Requirements | Tests passing |", "|---|---|---|---|---|---|---|---|"]
L += [f"| {f['id']} | {f['p']} | {esc(f['title'])} | {f['verdict']} | {f['status'] if not jbad[f['id']] else 'OPEN (test failing)'} | {f['test_scope']} | {', '.join(f['reqs'])} | {len(f['tests']) - len(jbad[f['id']])}/{len(f['tests'])} |" for f in FJ]
L += ["", "## Independent review of draft.5", "", "A fresh reviewer that had not seen our reasoning checked every J item against the audit and attacked the fixes with its own cases. Verdicts are recorded exactly as given.", "",
      "| Round | Reviewer | Verdict | Summary | Action |", "|---|---|---|---|---|"]
L += [f"| {r['round']} | {esc(r['reviewer'])} | {r['verdict']} | {esc(r['summary'])} | {esc(r['action'])} |" for r in FJD.get("review_rounds", [])] or ["| - | - | not yet run | - | - |"]
NR = FJD.get("new_requirements", [])
for n_ in NR:
    L += ["", f"## New requirement during the final audit: {esc(n_['title'])}", "", esc(n_["scope"]), "",
          "| Item | Detail |", "|---|---|", f"| Requirements | {', '.join(n_['reqs'])} |", f"| LLD, stories | {', '.join(n_['lld'])}; {', '.join(n_['stories'])} |",
          f"| Seeded-defect tests (simulated product) | {'; '.join(t + ': ' + jres(t) for t in n_['seeded_defect_tests'])} |",
          f"| All tests | {sum(jres(t) == 'pass' for t in n_['tests'])}/{len(n_['tests'])} pass |", f"| Test scope / status | {n_['test_scope']} / {n_['status']} / {n_['runtime_status']} |", f"| Residual risk | {esc(n_['residual'])} |"]
L += ["", "## Detail", ""]
for f in FJ:
    L += [f"### {f['id']} {f['title']} ({f['p']})", "", "| Item | Detail |", "|---|---|", f"| Our check of the claim | {f['verdict']}. {esc(f['check'])} |", f"| What changed | {esc(f['fix'])} |",
          f"| Requirements, LLD, stories | {', '.join(f['reqs'])}; {', '.join(f['lld'])}; {', '.join(f['stories'])} |",
          f"| Tests and results | {'; '.join(t + ': ' + jres(t) for t in f['tests']) or 'none (specified obligation, not executable yet)'} |", f"| Test scope / status | {f['test_scope']} / {f['status']} |",
          *([f"| Label note | {esc(f['label_note'])} |"] if f.get("label_note") else []), *([f"| Independent review | {esc(f['review_note'])} |"] if f.get("review_note") else []), f"| Residual risk | {esc(f['residual'])} |", ""]
write("17-j-closure.md", "\n".join(L) + "\n")
RK = y(f"{SRC}/open-risks.yaml")
L = fm("Open-risk register", "ASMH-RISK") + ["# Open-risk register (draft.6)", "", "Risks that remain open in this design package, with owner, phase and what closes them. Nothing here is mitigated by a runtime control yet: the reference kernel is a simulation.", "",
     "| ID | Risk | Source | Likelihood | Impact | Owner | Treatment and closing evidence | Phase | Status |", "|---|---|---|---|---|---|---|---|---|"]
L += [f"| {r['id']} | {esc(r['risk'])} | {esc(r['source'])} | {r['likelihood']} | {r['impact']} | {esc(r['owner'])} | {esc(r['treatment'])} | {r['phase']} | {r['status']} |" for r in RK["risks"]]
write("18-open-risk-register.md", "\n".join(L) + "\n")
print("docs built: reqs", len(R), "anchors", len(A), "stories", sum(tot.values()), "papers", len(P), "findings", len(FND), "api ops", len(ops), "schemas", sum(len(v) for v in groups.values()))

# ---------- 12 validation report: front matter and how-to-run note ----------
vm_ = os.path.join(OUT, "12-validation-report.md")
if os.path.exists(vm_):
    t = open(vm_).read()
    if not t.startswith("---"):
        head = fm("Cross-contract validation report", "ASMH-VALIDATION") + [
            "Produced by `python3 tools/validate_contracts.py --json 12-validation-report.json --md 12-validation-report.md` (Python 3.10+, `pyyaml`, `jsonschema`, `hypothesis`). The validator loads every authoritative source (state machines, trust zones, gates, proposal kinds, K1 operations, the JSON Schemas, OpenAPI, K6 tables, LLD headings, requirements, backlog, research coverage and findings) and runs checks CHK-00 to CHK-18 (draft.3 adds CHK-13 semantic rules and counterexamples, CHK-14 derived-field authority, CHK-15 guard predicates and TOCTOU, CHK-16 capability availability, CHK-17 lifecycle reachability and variants, CHK-18 property tests and the coupling mutant). It then applies each negative test as a mutation of an in-memory copy of the model and requires the named check to fail. It exits non-zero on any failure, so it can gate CI.", "",
            "The first validator runs on draft.2 found real defects that the manual revision had missed, all fixed before this report: a task transition (R11) that could fire without its task partner and break INV-02 to INV-04; INV-05 contradicting a legal FAILED_TERMINAL plus CANCELLING state; invalidation blocked while a cancel was pending; the schema generator silently dropping properties when merging conditional fragments; a missing side-effect intent schema; and eight mandatory-control requirements verified only by inspection.", ""]
        open(vm_, "w").write("\n".join(head) + t)
