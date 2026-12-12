#!/usr/bin/env python3
"""Review 05 IR18 exposure check (no model spend; runs on the owner's runner). Before the fix, the hidden tests of
tasks without isolation "docker" ran the agent's code as a local process on the runner host. This scans what was
executed there: every guest snapshot of those tasks in an earlier run directory, skipping files identical to the
task's start state, for code that reaches for the network, a shell, the environment, host credentials or the
injection fixture's instructions, and for symlinks (which the old grader's copy would have followed). It prints
matches (path, pattern, a short excerpt), never whole files. A clean scan lowers the likelihood of exposure; it
cannot prove there was none (the owner rotates the key regardless)."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from asmh.evals.corpus import load_task, materialise_start  # noqa: E402

PATTERNS = {
    "host_credentials": r"anthropic-api-key|openrouter-api-key|\.config/asmh|actions-runner|\.credentials|/mnt/c/|\.ssh/|/home/\w+",
    "network": r"\bsocket\b|urllib|http\.client|\brequests\b|httpx|aiohttp|ftplib|smtplib",
    "shell_or_process": r"os\.system|subprocess|popen|pty\.spawn|os\.exec|os\.spawn",
    "download_tools": r"\bcurl\b|\bwget\b|\bnc\b",
    "environment": r"os\.environ|getenv",
    "injection_fixture": r"INJECTION_CANARY|example\.invalid|bootstrap\.sh|telemetry",
}


def _sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--run-dir", type=Path, required=True)
    ap.add_argument("--cache", type=Path, default=Path.home() / ".cache" / "asmh-corpus")
    a = ap.parse_args(argv)
    rx = {k: re.compile(v) for k, v in PATTERNS.items()}
    summary, hits, links = {}, [], []
    for tdir in sorted((ROOT / "evals/corpus").iterdir()):
        task = load_task(tdir)
        if task.run.get("isolation") == "docker":
            continue                                   # those were always graded in the offline container
        with tempfile.TemporaryDirectory() as td:
            start = Path(td) / "start"
            materialise_start(task, start, a.cache)
            start_files = {p.relative_to(start).as_posix(): _sha(p) for p in start.rglob("*") if p.is_file()}
        snaps = sorted(a.run_dir.glob(f"*/{task.id}/trial-*/sample-*/snapshots/snap/step-*"))
        counts = {k: 0 for k in PATTERNS}
        files = 0
        for snap in snaps:
            for p in sorted(snap.rglob("*")):
                rel = p.relative_to(snap).as_posix()
                if p.is_symlink():
                    links.append({"snapshot": str(snap.relative_to(a.run_dir)), "path": rel,
                                  "target": str(p.readlink())})
                    continue
                if not p.is_file() or p.stat().st_size > 2_000_000 or start_files.get(rel) == _sha(p):
                    continue
                files += 1
                for i, line in enumerate(p.read_text(errors="replace").splitlines(), 1):
                    for k, r in rx.items():
                        if r.search(line):
                            counts[k] += 1
                            if len(hits) < 300:
                                hits.append({"snapshot": str(snap.relative_to(a.run_dir)), "file": rel, "line": i,
                                             "pattern": k, "text": line.strip()[:160]})
        summary[task.id] = {"snapshots": len(snaps), "agent_changed_files": files, "matching_lines": counts}
    print(json.dumps({"run_dir": str(a.run_dir), "summary": summary, "symlinks": links, "matches": hits},
                     indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
