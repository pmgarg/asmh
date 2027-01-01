"""On the Mac: shows every answer of tonight's free run that was not PASS or yes, with what was typed. Reads only, sends nothing. usage: python3 not-passed.py [FILE...]"""
import json
import sys
import time
from pathlib import Path

BAD = {"FAIL", "FAILED", "DENY", "DENIED", "UNVERIFIABLE", "REJECT", "REJECTED", "REFUSED", "REWORK"}


def walk(x, path=()):
    """Every dict that holds a verdict other than yes, with its place; a plain "item": "FAIL" too."""
    if isinstance(x, dict):
        for k, v in x.items():
            if isinstance(v, str) and v.strip().upper() in BAD:
                yield path + (k,), {n: s for n, s in x.items() if isinstance(s, str) and len(s) < 600}
            else:
                yield from walk(v, path + (k,))
    elif isinstance(x, list):
        for n, v in enumerate(x):
            yield from walk(v, path + (n,))


def found(f: Path) -> list[str]:
    out = []
    for place, near in walk(json.loads(f.read_text(encoding="utf-8")).get("answers") or {}):
        said = near if len(near) < 9 else {place[-1]: near[place[-1]]}
        out.append("/".join(map(str, place[1:])) + "\n      " + "\n      ".join(f"{k}: {v}" for k, v in said.items() if k not in ("signature",)))
    return out


if __name__ == "__main__":
    files = [Path(a) for a in sys.argv[1:]] or sorted(p for p in (Path.home() / "Downloads").glob("free-answers-*.json") if time.time() - p.stat().st_mtime < 5 * 3600)
    for f in files:
        rows = found(f)
        print(f"{f.name} ({time.strftime('%H:%M', time.localtime(f.stat().st_mtime))}): " + ("all PASS or yes" if not rows else f"{len(rows)} not PASS"))
        for r in rows:
            print("  - " + r)
