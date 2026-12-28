"""The stored data of a deployed product: taken out, put back and compared (FR-RL-06, FR-RL-07, FR-OP-08; LLD C16.8).

The product wrote these files, so nothing here opens one in the caller's process: every look at one happens in a container without a network.
Only an SQLite store (`environment.store` of the runtime manifest, kind "sqlite") can be read; any other kind is refused, never passed over."""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any, Mapping

from asmh.core.api import Unavailable, ValidationError, workdirs
from asmh.verify.api import HARDENING, RUNNER_IMAGE

DATA = "/data"
MAX_STORE = 256 << 20
_ENV = {k: os.environ[k] for k in ("PATH", "HOME", "DOCKER_HOST") if k in os.environ}

# a whole and consistent copy while the product runs: SQLite's own backup, never a copy of the file
_EXPORT = r"""
import os, sqlite3, sys
if not os.path.exists(sys.argv[1]): sys.exit(3)
a = sqlite3.connect("file:" + sys.argv[1] + "?mode=ro", uri=True); b = sqlite3.connect("/tmp/copy.db")
a.backup(b); b.close()
sys.stdout.buffer.write(open("/tmp/copy.db", "rb").read())
"""
_LOAD = r"""
import os, sys
for end in ("", "-wal", "-shm", "-journal"):
    if os.path.exists(sys.argv[1] + end): os.remove(sys.argv[1] + end)
open(sys.argv[1], "wb").write(sys.stdin.buffer.read())
"""
_COMPARE = r"""
import hashlib, json, random, sqlite3
def opened(p):
    c = sqlite3.connect("file:/in/" + p + "?mode=ro&immutable=1", uri=True)
    c.text_factory = lambda b: b.decode("utf-8", "surrogateescape")
    return c, [t for (t,) in c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
def columns(c, t):
    info = list(c.execute('PRAGMA table_info("' + t.replace('"', '""') + '")'))
    return [r[1] for r in info], [r[1] for r in sorted(info, key=lambda r: r[5]) if r[5]]
def rows(c, t, key, cols):
    q = lambda n: '"' + n.replace('"', '""') + '"'
    want = ", ".join(q(x) for x in [*(key or ["rowid"]), *cols]); k = len(key) or 1
    return {repr(r[:k]): r[k:] for r in c.execute("SELECT " + want + " FROM " + q(t))}
def checksum(got):
    h = hashlib.sha256()
    for k in sorted(got): h.update((k + repr(got[k])).encode("utf-8", "surrogateescape"))
    return "sha256:" + h.hexdigest()
a, before = opened("before"); b, after = opened("after")
out = {}
for t in before:
    cols, key = columns(a, t)
    if t not in after:
        out[t] = {"gone": True, "rows_before": len(rows(a, t, key, []))}; continue
    now, now_key = columns(b, t)
    both = [c for c in cols if c in now]
    x, y = rows(a, t, key, both), rows(b, t, key if set(key) <= set(now) else now_key, both)
    kept = {k: v for k, v in y.items() if k in x}
    changed = [k for k in kept if kept[k] != x[k]]
    pick = random.Random(0).sample(sorted(x), min(20, len(x)))
    out[t] = {"rows_before": len(x), "rows_after": len(y), "missing": len(set(x) - set(y)), "changed": len(changed),
              "checksum_before": checksum(x), "checksum_after": checksum(kept), "columns_gone": sorted(set(cols) - set(now)),
              "sampled": len(pick), "samples_equal": sum(k in y and x[k] == y[k] for k in pick)}
print(json.dumps({"tables": out, "new_tables": sorted(set(after) - set(before)),
                  "sound": [c.execute("PRAGMA integrity_check").fetchone()[0] for c in (a, b)]}))
"""

_COLUMNS = r"""
import json, sqlite3
c = sqlite3.connect("file:/in/store?mode=ro&immutable=1", uri=True)
c.text_factory = lambda b: b.decode("utf-8", "surrogateescape")
names = [t for (t,) in c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
print(json.dumps({t: [r[1] for r in c.execute('PRAGMA table_xinfo("' + t.replace('"', '""') + '")')] for t in names}))
"""


def store_of(runtime: Mapping[str, Any]) -> str | None:
    """The path of the product's store in its own container, or None for a product that declares none."""
    s = (runtime.get("environment") or {}).get("store") if isinstance(runtime.get("environment"), Mapping) else None
    if not s:
        return None
    path = s.get("path") if isinstance(s, Mapping) else None
    if s.get("kind") != "sqlite" or not isinstance(path, str) or not path.startswith("/") or path.endswith("/") or ".." in path.split("/"):
        raise ValidationError("the stored data of this product cannot be handled: only an SQLite file at an absolute path can")
    return path


def exported(volume: str, name: str, *, image: str = RUNNER_IMAGE) -> bytes | None:
    """A consistent copy of the store in this volume; None: there is none yet."""
    r = _run(["-v", f"{volume}:{DATA}"], image, _EXPORT, f"{DATA}/{name}")
    if r.returncode == 3:
        return None
    if r.returncode or len(r.stdout) > MAX_STORE:
        raise Unavailable(f"the stored data could not be copied: {r.stderr.decode(errors='replace')[-300:] or 'it is too large'}")
    return r.stdout


def loaded(volume: str, name: str, data: bytes, *, image: str = RUNNER_IMAGE) -> None:
    r = _run(["-v", f"{volume}:{DATA}"], image, _LOAD, f"{DATA}/{name}", stdin=data)
    if r.returncode:
        raise Unavailable(f"the stored data could not be put back: {r.stderr.decode(errors='replace')[-300:]}")


def compared(before: bytes, after: bytes, *, image: str = RUNNER_IMAGE) -> dict[str, Any]:
    """Every table of `before` against `after`: row counts, a checksum over the columns both have, rows that are missing or changed, and
    sampled rows. `why`: what of the stored data did not survive, [] when all of it did. New rows, tables and columns are reported only."""
    got = _read(image, _COMPARE, before=before, after=after)
    why = [] if got["sound"] == ["ok", "ok"] else [f"SQLite finds a store damaged: {got['sound']}"]
    for t, x in got["tables"].items():
        if x.get("gone"):
            why.append(f"table {t} is gone with {x['rows_before']} rows")
        elif x["missing"] or x["changed"] or x["columns_gone"] or x["samples_equal"] != x["sampled"]:
            why.append(f"table {t}: {x['missing']} rows missing, {x['changed']} changed, columns gone {x['columns_gone']}")
    return {**got, "why": why}


def rows(store: bytes, *, image: str = RUNNER_IMAGE) -> dict[str, int]:
    """{table: how many rows it has}."""
    return {t: x["rows_before"] for t, x in compared(store, store, image=image)["tables"].items()}


def columns(store: bytes, *, image: str = RUNNER_IMAGE) -> dict[str, list[str]]:
    """{table: its columns, the generated and hidden ones too}."""
    return _read(image, _COLUMNS, store=store)


def _read(image: str, script: str, **files: bytes) -> dict[str, Any]:
    with workdirs.held("release-data") as d:
        for name, data in files.items():
            (Path(d) / name).write_bytes(data)
            (Path(d) / name).chmod(0o644)
        Path(d).chmod(0o755)
        r = _run(["-v", f"{d}:/in:ro"], image, script)
    try:
        return json.loads(r.stdout)
    except ValueError:
        raise Unavailable(f"the stored data could not be read: {r.stderr.decode(errors='replace')[-300:]}") from None


def _run(mounts: list[str], image: str, script: str, *args: str, stdin: bytes = b"") -> subprocess.CompletedProcess:
    try:
        return subprocess.run(["docker", "run", "--rm", "-i", "--network", "none", *HARDENING, *mounts, image, "python", "-I", "-c", script, *args],
                              input=stdin, capture_output=True, env=_ENV, timeout=300)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise Unavailable(f"the container engine did not answer: {type(e).__name__}") from None


__all__ = ["DATA", "columns", "compared", "exported", "loaded", "rows", "store_of"]
