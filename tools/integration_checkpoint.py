#!/usr/bin/env python3
"""Daily A-B-C-D integration checkpoint (owner review 2026-12-12 item 6).

Composes the current heads of every workstream into one throwaway tree, resolves the shared governance
records mechanically (never by hand), and runs the checks on the composition:

    python3 tools/integration_checkpoint.py compose --into /tmp/integ [--base refs/remotes/origin/governance/phase1-controls]
                                                    [--head refs/remotes/origin/phase1/ws-b-policy ...]
    python3 tools/integration_checkpoint.py resolve          # inside a tree with a conflicted merge

Resolution rules (the only files allowed to conflict are the shared governance records):
  * governance/implementation-ledger.json: three-way merge per entry (stories.<id>, requirements.<id>, ...);
    a story changed on both sides takes the side of its owning workstream (plan stories.<id>.ws); a requirement
    changed on both sides (several workstreams implement parts of it) unions code_refs/evidence/notes and keeps
    the LESS advanced status, so the composition never claims more than every contributor; any other conflict
    fails the checkpoint.
  * governance/PROGRESS.md and other handoff-style markdown: union of both sides (records only append).
Any conflict in code, tests or tools fails the checkpoint: it is reported to the owning workstreams.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

LEDGER = "governance/implementation-ledger.json"
PLAN = "governance/plans/phase1-workstreams.json"
UNION_FILES = ("governance/PROGRESS.md",)
DEFAULT_BASE = "refs/remotes/origin/governance/phase1-controls"
WS_ORDER = ("a", "b", "c", "d", "exit")


def workstream_tips(repo: Path) -> list[str]:
    """Every phase1/ws-<x>-* branch on origin that no other branch of the same workstream contains (stack tops),
    workstream A first; the integration branch itself is never an input."""
    refs = [r for r in git("for-each-ref", "--format=%(refname)", "refs/remotes/origin/phase1/", cwd=repo).split()
            if r.split("/")[-1].startswith("ws-") and not r.endswith("/ws-exit-integration")]
    tips = []
    for r in refs:
        ws = r.split("/")[-1].split("-")[1]
        same = [o for o in refs if o != r and o.split("/")[-1].split("-")[1] == ws]
        if not any(subprocess.run(["git", "merge-base", "--is-ancestor", r, o], cwd=repo).returncode == 0 for o in same):
            tips.append(r)
    return sorted(tips, key=lambda r: (WS_ORDER.index(r.split("/")[-1].split("-")[1]), r))


def git(*args: str, cwd: Path, check: bool = True) -> str:
    out = subprocess.run(("git",) + args, cwd=cwd, capture_output=True, text=True)
    if check and out.returncode:
        raise RuntimeError(f"git {' '.join(args)}: {out.stderr.strip()}")
    return out.stdout


def _blob(cwd: Path, stage: int, path: str) -> str:
    return git("show", f":{stage}:{path}", cwd=cwd)


ORDER = ("NOT_STARTED", "IN_PROGRESS", "IMPLEMENTED", "CANDIDATE_READY", "ACCEPTED")


def merge_requirement(o: dict, t: dict, b: dict | None = None) -> dict | None:
    """Both sides changed one requirement (`b`: as it was before): union the references. The status is that of the side that
    changed it; when both did, the less advanced one (P0B-09)."""
    if set(o) - {"status", "code_refs", "evidence", "note", "independent_review"} or \
       set(t) - {"status", "code_refs", "evidence", "note", "independent_review"} or \
       o.get("independent_review") != t.get("independent_review") or \
       o.get("status") not in ORDER or t.get("status") not in ORDER:
        return None
    was = (b or {}).get("status")
    changed = [x["status"] for x in (o, t) if x["status"] != was] or [o["status"]]
    out = {"status": min(changed, key=ORDER.index)}
    for k in ("code_refs", "evidence"):
        out[k] = sorted(set(o.get(k, [])) | set(t.get(k, [])))
    out["independent_review"] = o.get("independent_review")
    notes = [x["note"] for x in (o, t) if x.get("note")]
    if notes:
        out["note"] = "; ".join(dict.fromkeys(notes))
    return out


def merge_ledger(base: dict, ours: dict, theirs: dict, owner_of, their_ws: str | None) -> tuple[dict, list[str]]:
    """Three-way merge at entry level. Returns (merged, unresolved conflicts)."""
    merged, problems = json.loads(json.dumps(ours)), []
    for section, t_entries in theirs.items():
        b_entries, o_entries = base.get(section), ours.get(section)
        if not isinstance(t_entries, dict) or not isinstance(o_entries, dict) or not isinstance(b_entries, dict):
            if t_entries != o_entries:
                if t_entries == b_entries:
                    continue
                if o_entries == b_entries:
                    merged[section] = t_entries
                else:
                    problems.append(f"{section}: changed on both sides")
            continue
        for key in sorted(set(t_entries) | set(o_entries) | set(b_entries)):
            b, o, t = b_entries.get(key), o_entries.get(key), t_entries.get(key)
            if t == o or t == b:
                continue
            if o == b or section == "stories" and their_ws and owner_of(key) == their_ws:
                merged[section][key] = t
                if t is None:
                    del merged[section][key]               # deleted there: gone, not null
            elif section == "stories" and owner_of(key) not in (None, their_ws):
                continue                                    # ours belongs to the owner (or an earlier head)
            elif section == "requirements" and isinstance(o, dict) and isinstance(t, dict) \
                    and (both := merge_requirement(o, t, b if isinstance(b, dict) else None)) is not None:
                merged[section][key] = both
            else:
                problems.append(f"{section}.{key}: changed on both sides")
    return merged, problems


def _union(cwd: Path, path: str) -> None:
    parts = [cwd / f".ckpt.{n}" for n in ("o", "b", "t")]
    for p, stage in zip(parts, (2, 1, 3)):
        p.write_text(_blob(cwd, stage, path))
    subprocess.run(["git", "merge-file", "--union", str(parts[0]), str(parts[1]), str(parts[2])], cwd=cwd)
    (cwd / path).write_text(parts[0].read_text())
    for p in parts:
        p.unlink()


def resolve(cwd: Path, their_ws: str | None) -> list[str]:
    conflicted = [p for p in git("diff", "--name-only", "--diff-filter=U", "-z", cwd=cwd).split("\0") if p]
    plan = json.loads((cwd / PLAN).read_text())
    problems: list[str] = []
    for path in conflicted:
        if path == LEDGER:
            b, o, t = (json.loads(_blob(cwd, s, path)) for s in (1, 2, 3))
            merged, errs = merge_ledger(b, o, t, lambda sid: plan["stories"].get(sid, {}).get("ws"), their_ws)
            problems += [f"{path}: {e}" for e in errs]
            (cwd / path).write_text(json.dumps(merged, indent=1, ensure_ascii=False) + "\n")
        elif path in UNION_FILES or path.startswith("governance/handoffs/"):
            _union(cwd, path)
        else:
            problems.append(f"{path}: code/test conflict, owning workstreams must reconcile")
            continue
        git("add", path, cwd=cwd)
    return problems


def _ws_of(head: str) -> str | None:
    name = head.split("/")[-1]
    if name.startswith("ws-"):
        return name.split("-")[1].upper()
    return None


def compose(into: Path, base: str, heads: list[str]) -> int:
    repo = Path(__file__).resolve().parents[1]
    git("fetch", "-q", "origin", cwd=repo)
    if into.exists():
        git("worktree", "remove", "--force", str(into), cwd=repo, check=False)
    git("worktree", "add", "-q", "--detach", str(into), base, cwd=repo)
    report = {"base": f"{base} {git('rev-parse', base, cwd=repo).strip()}", "heads": {}, "problems": []}
    for head in heads:
        report["heads"][head] = git("rev-parse", head, cwd=repo).strip()
        out = subprocess.run(["git", "merge", "--no-edit", "-q", head], cwd=into, capture_output=True, text=True)
        if out.returncode:
            problems = resolve(into, _ws_of(head))
            report["problems"] += [f"{head}: {p}" for p in problems]
            if problems:
                break
            git("-c", "core.editor=true", "commit", "--no-edit", "-q", cwd=into)
    report["tree"] = git("rev-parse", "HEAD", cwd=into).strip()
    print(json.dumps(report, indent=1))
    return 1 if report["problems"] else 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("compose")
    c.add_argument("--into", type=Path, required=True)
    c.add_argument("--base", default=DEFAULT_BASE)
    c.add_argument("--head", action="append")
    r = sub.add_parser("resolve")
    r.add_argument("--ws")
    a = ap.parse_args(argv)
    if a.cmd == "compose":
        repo = Path(__file__).resolve().parents[1]
        git("fetch", "-q", "origin", cwd=repo)
        return compose(a.into, a.base, a.head or workstream_tips(repo))
    problems = resolve(Path.cwd(), a.ws)
    print("\n".join(problems) or "resolved")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
