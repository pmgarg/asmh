"""Throwaway measurement, never merged: does the writing back of earlier files delay a decision's own flush to disk on this machine?"""
import os, shutil, threading, time
from tests.dev.test_cp30_release_timing import timed_world, send

MB = int(os.environ.get("ZZ_MB", "1500")); S = float(os.environ.get("ZZ_S", "45"))

def dirty():
    return " ".join(l.split()[1] for l in open("/proc/meminfo") if l.startswith(("Dirty", "Writeback:")))

def test_measure(tmp_path, base_registry):
    t0 = time.monotonic(); say = lambda *a: print("ZZ", round(time.monotonic() - t0, 1), *a)
    print(); say("free MB", shutil.disk_usage(tmp_path).free >> 20, "dirty/writeback kB", dirty(), *(open(f"/proc/sys/vm/{k}").read().strip() for k in ("dirty_expire_centisecs", "dirty_background_ratio", "dirty_ratio")))
    w, _ = timed_world(tmp_path, base_registry); n = [0]
    def observe(name, seconds):
        stop = time.monotonic() + seconds; flush, dec, late = [], [], 0
        f = open(tmp_path / "probe", "ab")
        def probe():
            while time.monotonic() < stop:
                t = time.perf_counter(); f.write(b"x" * 4096); f.flush(); os.fdatasync(f.fileno()); ms = (time.perf_counter() - t) * 1000
                flush.append(ms)
                if ms > 100: say(name, "FLUSH ms", round(ms), "dirty", dirty())
                time.sleep(0.02)
        th = threading.Thread(target=probe); th.start()
        while time.monotonic() < stop:
            n[0] += 1; t = time.perf_counter(); r = send(w, f"k-zz{n[0]}"); ms = (time.perf_counter() - t) * 1000; dec.append(ms)
            if ms > 100 or r.status != 200: say(name, "DECISION ms", round(ms), r.status, (r.body.get("reasons") or [])[:2]); late += r.status != 200
            time.sleep(0.05)
        th.join(); q = lambda v, p: round(sorted(v)[min(len(v) - 1, int(len(v) * p))], 1)
        say("SUM", name, "flushes", len(flush), "p50 p99 max", q(flush, .5), q(flush, .99), q(flush, 1), "decisions", len(dec), q(dec, .5), q(dec, .99), q(dec, 1), "not answered", late, "dirty", dirty())
    observe("before", 12)
    for i in range(MB // 50):
        with open(tmp_path / f"big{i}", "wb") as g: g.write(os.urandom(1 << 20) * 50)
    say("written", MB, "MB, dirty", dirty())
    observe("after-writing", S)
    t = time.perf_counter(); os.sync(); say("sync took s", round(time.perf_counter() - t, 1))
    observe("after-sync", 12)
    for p in tmp_path.glob("big*"): p.unlink()
    assert False, "measured"
