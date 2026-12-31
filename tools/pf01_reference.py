"""A READ-ONLY LOOK at the load of the reference host, on a throwaway branch beside the candidate. It measures no policy decision, runs no test and is
no evidence for NFR-PF-01. It prints names of programs only, never their arguments, and stops nothing."""
from __future__ import annotations

import json
import os
import pwd
import statistics
import sys
import tempfile
import time
from pathlib import Path

HZ = os.sysconf("SC_CLK_TCK")


def rd(p):
    try:
        return Path(p).read_text()
    except OSError as e:
        return f"unreadable: {type(e).__name__}"


def procs():
    up, out = float(rd("/proc/uptime").split()[0]), {}
    for d in Path("/proc").iterdir():
        if d.name.isdigit():
            try:
                raw, uid = (d / "stat").read_text(), d.stat().st_uid
            except OSError:
                continue
            f = raw[raw.rindex(")") + 2:].split()
            try:
                user = pwd.getpwuid(uid).pw_name
            except KeyError:
                user = str(uid)
            out[int(d.name)] = {"name": raw[raw.index("(") + 1:raw.rindex(")")], "user": user, "state": f[0], "ppid": int(f[1]),
                                "cpu": int(f[11]) + int(f[12]), "age_s": round(up - int(f[19]) / HZ)}
    return out


def busiest(seconds):
    a, s0, t = procs(), rd("/proc/stat").splitlines()[0].split()[1:], time.monotonic()
    time.sleep(seconds)
    b, s1, dt = procs(), rd("/proc/stat").splitlines()[0].split()[1:], time.monotonic() - t
    rows = sorted(({**b[p], "pid": p, "cpu_percent": round((b[p]["cpu"] - a[p]["cpu"]) / HZ / dt * 100, 1)} for p in b if p in a),
                  key=lambda r: -r["cpu_percent"])
    d = [int(y) - int(x) for x, y in zip(s0, s1)]
    names = ["user", "nice", "system", "idle", "iowait", "irq", "softirq", "steal"]
    return {"cpu_share_percent": {n: round(v / max(sum(d[:8]), 1) * 100, 1) for n, v in zip(names, d)},
            "busiest": [{k: r[k] for k in ("pid", "name", "user", "age_s", "cpu_percent")} for r in rows[:12] if r["cpu_percent"] > 0.2],
            "waiting_for_disk": sorted({r["name"] for r in b.values() if r["state"] == "D"}), "processes": len(b)}


def ms(xs):
    xs = sorted(xs)
    return {"p50_ms": round(statistics.median(xs), 3), "p95_ms": round(xs[int(len(xs) * .95)], 3), "max_ms": round(xs[-1], 3)}


def disk(folder, n=200):
    with tempfile.NamedTemporaryFile(dir=folder) as f:
        out = []
        for _ in range(n):
            t = time.perf_counter()
            f.write(b"x" * 4096)
            f.flush()
            os.fsync(f.fileno())
            out.append((time.perf_counter() - t) * 1000)
    return ms(out)


def cpu(n=60):
    out = []
    for _ in range(n):
        t = time.perf_counter()
        sum(i * i for i in range(60000))
        out.append((time.perf_counter() - t) * 1000)
    return ms(out)


def main():
    out = Path(sys.argv[sys.argv.index("--out") + 1])
    rec = {"what": "LOOK AT THE HOST ONLY: no measurement of NFR-PF-01, no verdict", "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "loadavg": rd("/proc/loadavg").strip(), "uptime_s": float(rd("/proc/uptime").split()[0]),
           "pressure": {k: rd(f"/proc/pressure/{k}").strip().splitlines() for k in ("cpu", "io", "memory")},
           "memory": [x for x in rd("/proc/meminfo").splitlines() if x.startswith(("MemTotal", "MemAvailable", "SwapTotal", "SwapFree", "Dirty", "Writeback:"))]}
    rec["first"] = busiest(12)
    own = ("firecracker", "jailer", "dockerd", "containerd", "python", "pytest", "opa", "cosign", "node", "Runner", "uv", "qemu")
    rec["like_our_jobs"] = [{k: r[k] for k in ("name", "user", "age_s", "state")} | {"pid": p, "cpu_s": round(r["cpu"] / HZ)}
                            for p, r in sorted(procs().items()) if r["name"].startswith(own)]
    rec["disk_tmp"], rec["disk_work"], rec["cpu"] = disk("/tmp"), disk(out), cpu()
    rec["second"] = busiest(12)
    rec["loadavg_after"] = rd("/proc/loadavg").strip()
    out.mkdir(parents=True, exist_ok=True)
    (out / "pf01-reference.json").write_text(json.dumps(rec, indent=1))


main()
