"""After a private run has ended: its public summary (tests/dev/acceptance_run.public_summary) and, of its failures, only words of the harness's
own code: names with an underscore, words in capitals, names of errors and of schema fields. Every other word shows as ~, so no sentence
of the task, of the product or of a check is shown. Reads only. usage: python look3-e07.py REPORT.json (in the run's checkout)"""
import collections, json, re, sys
from pathlib import Path
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path.cwd()))
F = Path(sys.argv[1])
for f in sorted(F.parent.glob("*")):
    print("file", f.name[:30], f.stat().st_size, __import__("time").strftime("%H:%M:%S", __import__("time").gmtime(f.stat().st_mtime)))
rep = json.loads(F.read_text()) if F.is_file() else {}
from tests.dev.acceptance_run import _hidden_ids, public_summary  # noqa: E402
hidden = _hidden_ids(rep)
s = public_summary(rep)
calls = s.pop("calls", [])
for big in ("model_provenance", "isolation_detail", "context_management", "evidence_classes", "runs_unrecorded"):
    s.pop(big, None)
if isinstance(s.get("tasks"), list):
    s["tasks"] = dict(collections.Counter(f"{t.get('kind')} {t.get('state')}" for t in s["tasks"]))
if isinstance(s.get("isolation"), dict):
    s["isolation"] = str(s["isolation"])[:80]
print("SUMMARY", json.dumps(s, sort_keys=True)[:6000])
print("CALLS", len(calls), dict(collections.Counter(str(c.get("status")) for c in calls)), "problem", sum(bool(c.get("problem")) for c in calls),
      {k: round(sum(c.get(k) or 0 for c in calls), 4) for k in ("in", "out", "cache_read", "cache_write", "usd")})
code = "\n".join(p.read_text(errors="ignore") for p in Path("asmh").rglob("*.py") if "corpus" not in p.parts)
known = set(re.findall(r"[A-Za-z][A-Za-z0-9_]*", code))
PLAIN = set("""a an at be by for from has have in is it its may more no none not of on one only or than that the this to too was were with without additional
allowed already array attempt attempts because before after boolean budget call calls cannot character characters closed count current deadline denied duplicate
empty ended error errors exceeded exhausted expected expired failed field fields first found given got ids invalid item items key keys lease length less limit
list long match maximum message minimum missing model must named names non number object old open outside pattern permission policy properties property proposal
proposals protected provider reached reason refused rejected rejection repeat repeated request requests required response result results run runs sandbox schema
second seconds short state status stopped string submitted task tasks time timeout token tokens tool tools total turn turns type unexpected unknown unresolved
valid value values version wrong""".split())
W = re.compile(r"[A-Za-z][A-Za-z0-9_]*|\d+|[^\sA-Za-z0-9]+|\s+")
def ok(w):
    if w.isdigit(): return len(w) < 6
    if not w[0].isalpha(): return True
    if hidden is not None and hidden.search(w): return False
    return w.lower() in PLAIN or (w in known and ("_" in w.strip("_") or (w.isupper() and len(w) > 2) or re.fullmatch(r"[A-Z][a-z]+([A-Z][a-z]+)+|[A-Z][a-zA-Z]*Error", w) is not None))
def safe(x, n=420):
    t = "".join(w if ok(w) or w.isspace() else "~" for w in W.findall(x if isinstance(x, str) else json.dumps(x, default=str)))
    return re.sub(r"~(?:[\s~.,'`-]*~)+", "~", re.sub(r"\s+", " ", t))[:n]
def show(title, rows, top=14):
    c = collections.Counter(rows)
    print(f"{title}: {sum(c.values())}")
    for r, n in c.most_common(top): print(f"  x{n} {r}")
d = rep.get("diagnostics") or {}
show("RUNS", [f"{r.get('task_kind')} status={r.get('status')} outcome={safe(r.get('outcome'), 60)} proposals={len(r.get('proposal_ids') or [])} errors={safe(r.get('errors'), 500)}"
              for r in d.get("runs") or []], 24)
show("ACKS", [safe({k: v for k, v in a.items() if not re.search(r"(^|_)(id|ids|digest|ref|at|seq)$|^run|^task", k)}) for a in d.get("proposal_acks") or []
              if "ACCEPTED" not in json.dumps(a)], 24)
show("APPROVALS", [f"{a.get('kind')} {a.get('state')}" for a in d.get("approvals") or []])
show("OUTBOX", [safe(o, 300) for o in d.get("outbox_failures") or []], 6)
last = [t for t in d.get("trajectories") or []]
show("LAST TOOL CALLS", [f"{t.get('task_kind')} calls={t.get('calls')} " + " > ".join(safe(e, 40) for e in (t.get("events") or [])[-4:]) for t in last], 24)
show("ERRORS", [safe(e, 260) for e in rep.get("errors") or []], 6)
show("BLOCKERS", [safe(b, 300) for b in rep.get("blockers") or []], 12)
show("ACTIONS", [safe(re.sub(r"^r\d+ ", "", a), 260) for a in rep.get("actions") or [] if re.search(r"(?i)fail|refus|escal|error|gap", a)], 16)
log = F.parent / "log.txt"
if not rep and log.is_file():                                # no report: names only, no ordinary word at all
    PLAIN.clear()
    print("LOG, last lines"); [print("  ", safe(l, 200)) for l in log.read_text(errors="replace").splitlines()[-25:]]
