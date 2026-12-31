"""Second look at a running trial: names of steps, of transitions and of processes, and times. No content, no test, no verdict."""
import collections, os, sqlite3, subprocess, sys, time
from pathlib import Path
f = Path(sys.argv[1]); db = sqlite3.connect(f"file:{f}?mode=ro", uri=True, timeout=5)
q = lambda s, *a: db.execute(s, a).fetchall()
print("now", time.strftime("%H:%M:%S", time.gmtime()), "UTC, events", q("select count(*) from events")[0][0])
for kind in ("task", "execution_run", "project"):
    print(f"{kind} transitions:")
    for t, n, a, b in q("select transition_id, count(*), min(ts), max(ts) from events where subject_type=? and transition_id is not null group by 1 order by min(seq)", kind):
        print(f"   {t} x{n} {a[11:19]}-{b[11:19]}")
print("runs, start-end by state:")
for rid, state in q("select entity_id, state from projections where entity_type='execution_run' order by last_seq"):
    (a, b, n), = q("select min(ts), max(ts), count(*) from events where subject_type='execution_run' and subject_id=?", rid)
    print(f"  {a[11:19]}-{b[11:19]} {state}", end=";")
print("\nkinds from 16:54 on:")
for s, t, n, a, b in q("select subject_type, coalesce(transition_id, type), count(*), min(ts), max(ts) from events where substr(ts,12,5) >= '16:54' group by 1,2 order by min(seq)"):
    print(f"   {s} {t} x{n} {a[11:19]}-{b[11:19]}")
print("newest files:")
fs = []
for d, _, names in os.walk(f.parent):
    for n in names:
        try: fs.append((os.stat(os.path.join(d, n)).st_mtime, os.path.relpath(os.path.join(d, n), f.parent).split("/")[0], os.path.splitext(n)[1]))
        except OSError: pass
for (top, ext), m in sorted(((k, max(x[0] for x in fs if x[1:] == k)) for k in {x[1:] for x in fs}), key=lambda x: -x[1])[:12]:
    print("  ", time.strftime("%H:%M:%S", time.gmtime(m)), top[:40], ext[:12])
print("processes over 2 % or older than 20 minutes:")
for l in subprocess.run(["ps", "-eo", "pid,ppid,etimes,pcpu,rss,stat,wchan:22,comm", "--sort=-pcpu"], capture_output=True, text=True).stdout.splitlines()[:26]:
    print("  ", l)
