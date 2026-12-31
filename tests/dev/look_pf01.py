"""A measurement of where the time of a policy decision goes on this host (DEC31-01, DEC31-02). On a throwaway branch beside the candidate; no
evidence for NFR-PF-01 and no verdict. The load is the one of AT-NFR-PF-01 (4 callers, 600 decisions, durable log); each decision's evaluation and
the durable COMMIT are timed on their own, and the disk is probed before each round."""
from __future__ import annotations

import json
import multiprocessing as mp
import os
import statistics
import tempfile
import threading
import time
from pathlib import Path

from asmh.core.api import SqliteStateStore, Unavailable
from asmh.policy.api import PolicyEngine
from tests.dev.test_at_policy_runtime import K6_TYPES, _input


class Conn:
    def __init__(self, c, out):
        self.__dict__.update(c=c, out=out)

    def execute(self, sql, *a):
        if sql != "COMMIT":
            return self.c.execute(sql, *a)
        t = time.perf_counter()
        try:
            return self.c.execute(sql, *a)
        finally:
            self.out.append((time.perf_counter() - t) * 1000)

    def __getattr__(self, n):
        return getattr(self.c, n)

    def __setattr__(self, n, v):
        setattr(self.c, n, v)


def q(xs):
    xs = sorted(xs)
    return [round(v, 1) for v in (statistics.median(xs), xs[int(len(xs) * .95)], xs[int(len(xs) * .99)], xs[-1])]


def probe(folder, n=60):
    out = []
    with tempfile.NamedTemporaryFile(dir=folder) as f:
        for _ in range(n):
            t = time.perf_counter()
            f.write(b"x" * 4096)
            f.flush()
            os.fsync(f.fileno())
            out.append((time.perf_counter() - t) * 1000)
    return q(out)


def disk_writer(folder, stop):
    with tempfile.NamedTemporaryFile(dir=folder) as f:
        while not stop.is_set():
            f.seek(0)
            f.write(os.urandom(1 << 20))
            f.flush()
            os.fsync(f.fileno())


def burner(_folder, stop):
    while not stop.is_set():
        sum(i * i for i in range(20000))


def one_round(reg, folder):
    store = SqliteStateStore(str(folder / "load.db"))
    commits, evals, total, passes, late, errors = [], [], [], [], [], []
    store._conn = Conn(store._conn, commits)
    eng = PolicyEngine(reg, store)
    ev, cp = eng._evaluate_audited, store._checkpoint_passive

    def timed(fn, out):
        def f(*a, **k):
            t = time.perf_counter()
            try:
                return fn(*a, **k)
            finally:
                out.append((time.perf_counter() - t) * 1000)
        return f
    eng._evaluate_audited, store._checkpoint_passive = timed(ev, evals), timed(cp, passes)

    def caller(k):
        try:
            for i in range(150):
                inp, t = _input(K6_TYPES[(k + i) % len(K6_TYPES)], 1000 * (k + 1) + i), time.perf_counter()
                try:
                    eng.decide(inp)
                except Unavailable:
                    late.append(1)
                total.append((time.perf_counter() - t) * 1000)
        except BaseException as e:  # noqa: BLE001
            errors.append(repr(e))
    ts = [threading.Thread(target=caller, args=(k,)) for k in range(4)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    store.close()
    assert not errors, errors
    return {"decision": q(total), "evaluation": q(evals), "commit": q(commits), "commits": len(commits), "checkpoint_pass": q(passes) if passes else None,
            "passes": len(passes), "late": len(late)}


def test_where_the_time_goes(base_registry, tmp_path, capfd):
    ctx = mp.get_context("spawn")
    plan = [("quiet", None, 0)] * 6 + [("one disk writer", disk_writer, 1)] * 2 + [("12 busy processes", burner, 12)] * 2 + [("quiet", None, 0)] * 2
    for n, (what, fn, procs) in enumerate(plan):
        d = tmp_path / str(n)
        d.mkdir()
        stop = ctx.Event()
        ps = [ctx.Process(target=fn, args=(str(tmp_path), stop), daemon=True) for _ in range(procs)]
        [p.start() for p in ps]
        time.sleep(1.5 if ps else 0.2)
        try:
            rec = {"round": n, "what": what, "load": Path("/proc/loadavg").read_text().split()[0], "disk_probe": probe(str(tmp_path)), **one_round(base_registry, d)}
        finally:
            stop.set()
            [p.join(10) for p in ps]
        with capfd.disabled():
            print("ROUND", json.dumps(rec), flush=True)
