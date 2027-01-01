"""Throwaway measurement, never merged: where the time of a late decision goes on this machine."""
import os, time
from tests.dev.test_cp30_release_timing import timed_world, send

class Conn:
    def __init__(self, c, log): self.__dict__.update(_c=c, _l=log)
    def __getattr__(self, n): return getattr(self._c, n)
    def execute(self, sql, *a):
        t = time.perf_counter()
        try: return self._c.execute(sql, *a)
        finally:
            if sql == "COMMIT": self._l.append((time.perf_counter() - t) * 1000)

def spin():
    t = time.perf_counter(); x = 0
    for i in range(200000): x += i * i
    return (time.perf_counter() - t) * 1000

def raw(folder):
    with open(folder / "probe", "ab") as f:
        t = time.perf_counter(); f.write(b"x" * 8192); f.flush(); os.fdatasync(f.fileno()); return (time.perf_counter() - t) * 1000

def test_measure(tmp_path, base_registry):
    rows = []
    N = int(os.environ.get("ZZ_WORLDS", "150"))
    for n in range(N):
        d = tmp_path / f"w{n}"; d.mkdir()
        w, _ = timed_world(d, base_registry)
        log, eng = [], w.p.cp.policy_engine
        st = w.p.store; st._conn = Conn(st._conn, log)
        pdp = []
        real = eng._evaluate_audited
        def ev(*a, _r=real, **k):
            t = time.perf_counter()
            try: return _r(*a, **k)
            finally: pdp.append((time.perf_counter() - t) * 1000)
        eng._evaluate_audited = ev
        for k in range(5):
            log.clear(); pdp.clear()
            f, c = raw(d), spin()
            t = time.perf_counter(); r = send(w, f"k-zz{k}"); ms = (time.perf_counter() - t) * 1000
            rows.append((round(ms, 1), r.status, r.body.get("decision"), (r.body.get("reasons") or [])[:2], k, "pdp", round(sum(pdp), 1), "commits", [round(x, 1) for x in log], "fsync", round(f, 1), "cpu", round(c, 1)))
    rows.sort(key=lambda r: -r[0])
    ms = sorted(r[0] for r in rows); cs = sorted(x for r in rows for x in r[8]); q = lambda v, p: v[min(len(v) - 1, int(len(v) * p))]
    print("\nZZ total p50 p95 p99 max", q(ms, .5), q(ms, .95), q(ms, .99), ms[-1], "commit p50 p95 p99 max", q(cs, .5), q(cs, .95), q(cs, .99), cs[-1])
    for r in rows[:25]: print("ZZ", r)
    for r in rows[len(rows)//2:][:5]: print("ZZ mid", r)
    first = sorted(r[0] for r in rows if r[4] == 0); rest = sorted(r[0] for r in rows if r[4])
    print("ZZ first-in-world p50/p95/max", q(first, .5), q(first, .95), first[-1], "later", q(rest, .5), q(rest, .95), rest[-1])
    assert False, "measured"
