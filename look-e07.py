"""One look at a running trial: what stands and how old the last step is. Reads only; shows no content, no test and no verdict."""
import collections, json, os, sqlite3, sys, time
from datetime import datetime, timezone
db = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True, timeout=5)
q = lambda s, *a: db.execute(s, a).fetchall()
now = datetime.now(timezone.utc)
age = lambda ts: f"{(now - datetime.fromisoformat(ts.replace('Z', '+00:00'))).total_seconds() / 60:.1f} min ago"
print("now", now.strftime("%H:%M:%S"), "UTC, events", q("select count(*) from events")[0][0])
print("last steps:")
for typ, sub, ts in reversed(q("select type, subject_type, ts from events order by seq desc limit 12")):
    print("  ", ts[11:19], typ, sub)
for kind in ("project", "execution_run"):
    print(f"{kind}:", dict(collections.Counter(r[0] for r in q("select state from projections where entity_type=?", kind))))
print("tasks:", "  ".join(f"{ts[11:16]} {state}" for state, ts in q("select p.state, e.ts from projections p join events e on e.seq=p.last_seq where p.entity_type='task' order by p.last_seq")))
print("kinds of steps, newest first:")
for sub, n, ts in q("select subject_type, count(*), max(ts) from events group by subject_type order by max(ts) desc limit 22"):
    print(f"   {sub} x{n}, {age(ts)}")
print("load", " ".join(f"{x:.1f}" for x in os.getloadavg()))
