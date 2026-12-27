#!/usr/bin/env python3
"""Consolidated phase 1 finding register (owner standing rule 2026-12-15 01:41 UTC): every finding any independent
review raised, its correction, negative tests, production integration evidence and remaining limitations.

Sources (nothing is inferred from CI being green):
  candidates/integration/findings/reviews.json   the reviews and the findings each raised, closed or restated (A)
  candidates/integration/findings/ws-<x>.json    each owner's entries for the findings it owns (A, B, C, D, EXIT)

Review status comes only from the reviews: CLOSED (a review closed it), OPEN (the latest review that names it raised it
or restated it as open) or NOT_RESTATED (raised or open earlier, then neither closed nor restated: reviewer silence is
not closure). Builder status is the owner's claim: CORRECTED (awaiting review), IN_PROGRESS, NOT_STARTED, DEFERRED
(names the story or CR that carries it). The checker refuses an entry whose code path or test does not exist, a
CORRECTED entry without a negative test, and a CORRECTED entry with neither production evidence nor a stated
limitation saying why there is none. A finding with no entry is listed as MISSING. A finding owned by several
workstreams may have one entry per owner file; its builder status is the least advanced part.

  python tools/finding_register.py [--out-dir candidates/integration]   # writes phase1-finding-register.{md,json}
  python tools/finding_register.py --check                               # exit 1 on any problem or MISSING entry
"""
from __future__ import annotations

import argparse
import ast
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DIR = ROOT / "candidates/integration/findings"
BUILDER = ("CORRECTED", "IN_PROGRESS", "NOT_STARTED", "DEFERRED")
# A finding owned by several workstreams may carry one entry per owner file (its part); the row's builder status is
# the least advanced part, so one owner's CORRECTED never hides another owner's open part.
PROGRESS = {"NOT_STARTED": 0, "IN_PROGRESS": 1, "DEFERRED": 2, "CORRECTED": 3}
EVIDENCE_KINDS = ("COMPOSED_TEST", "CI", "KVM", "REAL_MODEL", "DOCUMENT")
RUN = re.compile(r"^https://github\.com/pmgarg/asmh/actions/runs/\d+(/job/\d+)?\Z")
CR_ID = re.compile(r"CR-[0-9]{4}")
CR_STATUS = re.compile(r"\bStatus:\s*\**\s*([A-Z_]+)")


def reviews(d: Path = DIR) -> list[dict]:
    return json.loads((d / "reviews.json").read_text(encoding="utf-8"))["reviews"]


def review_status(rv: list[dict]) -> dict[str, dict]:
    """finding id -> {raised_in, status, at, history}; later reviews override earlier ones."""
    out: dict[str, dict] = {}
    for r in rv:
        for fid in r.get("raised", []):
            out.setdefault(fid, {"raised_in": r["id"], "history": []})
        for key, st in (("raised", "OPEN"), ("open", "OPEN"), ("closed", "CLOSED")):
            for fid in r.get(key, []):
                f = out.setdefault(fid, {"raised_in": "?", "history": []})
                f["status"], f["at"] = st, r["id"]
                f["history"].append(f"{r['id']}:{st}")
    last = rv[-1]["id"]
    for f in out.values():
        if f.get("status") == "OPEN" and f["at"] != last:
            f["status"] = "NOT_RESTATED"
    return out


def _defined(path: Path) -> set[str]:
    names: set[str] = set()
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for n in ast.walk(tree):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            names.add(n.name)
        elif isinstance(n, ast.ClassDef):
            names.add(n.name)
            for m in n.body:
                if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    names.add(f"{n.name}::{m.name}")
    return names


def test_problem(node: str, root: Path = ROOT) -> str | None:
    path, _, name = node.partition("::")
    p = root / path
    if not p.is_file():
        return f"test file {path} does not exist"
    if name and name.split("[")[0] not in _defined(p):
        return f"test {node} is not defined"
    return None


def entry_problems(e: dict, root: Path = ROOT) -> list[str]:
    fid = e.get("id", "?")
    out = []
    if e.get("builder_status") not in BUILDER:
        out.append(f"{fid}: builder_status must be one of {BUILDER}")
    for k in ("title", "owners", "root_cause", "correction"):
        if not e.get(k):
            out.append(f"{fid}: {k} missing")
    for c in e.get("code", []):
        if not (root / c.split(":")[0]).exists():
            out.append(f"{fid}: code path {c} does not exist")
    for t in e.get("negative_tests", []) + e.get("positive_tests", []):
        if (p := test_problem(t, root)):
            out.append(f"{fid}: {p}")
    for ev in e.get("production_evidence", []):
        if ev.get("kind") not in EVIDENCE_KINDS:
            out.append(f"{fid}: evidence kind {ev.get('kind')!r} not in {EVIDENCE_KINDS}")
        elif ev["kind"] == "COMPOSED_TEST" and (p := test_problem(ev.get("ref", ""), root)):
            out.append(f"{fid}: {p}")
        elif ev["kind"] in ("CI", "KVM", "REAL_MODEL") and not RUN.match(ev.get("ref", "")):
            out.append(f"{fid}: {ev['kind']} evidence must be an Actions run URL")
        elif ev["kind"] == "DOCUMENT" and not (root / ev.get("ref", "")).exists():
            out.append(f"{fid}: document {ev.get('ref')} does not exist")
    if e.get("builder_status") == "CORRECTED":
        if not e.get("negative_tests"):
            out.append(f"{fid}: CORRECTED needs at least one negative test")
        if not e.get("production_evidence") and not e.get("limitations"):
            out.append(f"{fid}: CORRECTED needs production evidence or a limitation saying why there is none")
    if e.get("builder_status") == "DEFERRED":
        out += deferral_problems(e, root)
    return out


def approved_cr_problem(cr: str, fid: str, root: Path = ROOT) -> str | None:
    """None when governance/change-requests/<cr>.md (owner-only path; read, never written here) is an APPROVED change
    request that names the finding; else why not. A draft, a PROPOSED revision, a file elsewhere or a symlink fails."""
    if not CR_ID.fullmatch(cr):
        return f"{cr!r} is not a change-request id (CR-NNNN)"
    cr_dir = root / "governance/change-requests"
    p = cr_dir / f"{cr}.md"
    if p.is_symlink() or not p.is_file() or not p.resolve().is_relative_to(cr_dir.resolve()):
        return f"{cr}: no such change request in governance/change-requests"
    lines = p.read_text(encoding="utf-8").splitlines()
    if not lines or not lines[0].startswith(f"# {cr} ") or "DRAFT" in lines[0].upper():
        return f"{cr}: not an approved change request (empty, wrong heading or draft)"
    m = CR_STATUS.search("\n".join(lines[:15]))
    if not m or m.group(1) != "APPROVED":
        return f"{cr}: status is {m.group(1) if m else 'absent'}, not APPROVED (a draft never defers)"
    if not re.search(rf"(?<![A-Za-z0-9-]){re.escape(fid)}(?![0-9])", "\n".join(lines)):
        return f"{cr}: the approved text does not name {fid}"
    return None


def deferral_problems(e: dict, root: Path = ROOT) -> list[str]:
    """DEFERRED needs at least one exact APPROVED change request in carried_by that names the finding."""
    fid = e.get("id", "?")
    refs = e.get("carried_by")
    refs = [refs] if isinstance(refs, str) else refs if isinstance(refs, list) else []
    crs = [r for r in refs if isinstance(r, str) and CR_ID.fullmatch(r.strip())]
    if not crs:
        return [f"{fid}: DEFERRED needs carried_by naming an APPROVED change request (CR-NNNN); got {refs!r}"]
    why = [w for c in crs if (w := approved_cr_problem(c.strip(), fid, root))]
    if len(why) == len(crs):
        return [f"{fid}: DEFERRED refused: " + "; ".join(why)]
    return []


def merge_parts(parts: list[dict]) -> dict:
    """One row from the owners' entries for a finding (one entry per owner file)."""
    if len(parts) == 1:
        return {k: v for k, v in parts[0].items() if k not in ("id", "_file")} | {"source": parts[0]["_file"]}
    tag = lambda e, k: f"[{e['_file']}] {e.get(k, '')}"  # noqa: E731
    row: dict = {"builder_status": min((e["builder_status"] for e in parts), key=lambda b: PROGRESS.get(b, -1)),
                 "title": " / ".join(tag(e, "title") for e in parts),
                 "owners": sorted({o for e in parts for o in e.get("owners", [])}),
                 "root_cause": " ".join(tag(e, "root_cause") for e in parts),
                 "correction": " ".join(tag(e, "correction") for e in parts),
                 "parts": [{"source": e["_file"], "builder_status": e["builder_status"]} for e in parts],
                 "source": ", ".join(e["_file"] for e in parts)}
    for k in ("code", "negative_tests", "positive_tests", "production_evidence", "limitations", "carried_by"):
        vals = [v for e in parts for v in (e.get(k) if isinstance(e.get(k), list) else
                                           ([e[k]] if e.get(k) else []))]
        if vals:
            row[k] = vals
    return row


def load(d: Path = DIR, root: Path = ROOT) -> tuple[list[dict], list[str]]:
    rs = review_status(reviews(d))
    entries: dict[str, list[dict]] = {}
    problems: list[str] = []
    for f in sorted(d.glob("ws-*.json")):
        for e in json.loads(f.read_text(encoding="utf-8"))["findings"]:
            fid = e.get("id")
            if any(x["_file"] == f.name for x in entries.get(fid, [])):
                problems.append(f"{fid}: entered twice in {f.name}")
                continue
            if fid not in rs:
                problems.append(f"{fid}: no review raised it ({f.name})")
            problems += entry_problems(e, root)
            entries.setdefault(fid, []).append({**e, "_file": f.name})
    rows = []
    for fid, s in rs.items():
        e = merge_parts(entries[fid]) if fid in entries else None
        rows.append({"id": fid, "raised_in": s["raised_in"], "review_status": s.get("status", "OPEN"),
                     "review_at": s.get("at"), "history": s["history"],
                     **(e or {"builder_status": "MISSING", "title": "", "owners": [], "source": None})})
    for r in rows:
        if r["builder_status"] == "MISSING":
            problems.append(f"{r['id']}: no owner entry")
    return rows, problems


def _cell(x) -> str:
    if isinstance(x, list):
        return "<br>".join(_cell(i) for i in x)
    if isinstance(x, dict):
        return f"{x.get('kind')}: {x.get('ref')}" + (f" ({x['note']})" if x.get("note") else "")
    return str(x or "").replace("|", "\\|").replace("\n", " ")


def render(rows: list[dict], problems: list[str]) -> str:
    order = {"OPEN": 0, "NOT_RESTATED": 1, "CLOSED": 2}
    rows = sorted(rows, key=lambda r: (order.get(r["review_status"], 3), r["id"]))
    count = {k: sum(r["review_status"] == k for r in rows) for k in order}
    out = ["# Phase 1 consolidated finding register", "",
           "Generated by tools/finding_register.py from candidates/integration/findings/. Builder evidence only: a",
           "finding is closed only by an independent review. NOT_RESTATED = raised or open earlier, neither closed",
           "nor restated since (not treated as closed).", "",
           f"Findings: {len(rows)}. OPEN {count['OPEN']}, NOT_RESTATED {count['NOT_RESTATED']}, "
           f"CLOSED {count['CLOSED']}. Checker problems: {len(problems)}.", ""]
    if problems:
        out += ["## Checker problems", ""] + [f"- {p}" for p in problems] + [""]
    out += ["## Findings", "",
            "| Finding | Raised | Review status | Builder | Title | Owners | Root cause | Correction | Negative tests "
            "| Production evidence | Limitations |", "|" + "---|" * 11]
    for r in rows:
        out.append("| " + " | ".join(_cell(x) for x in (
            r["id"], r["raised_in"], f"{r['review_status']} ({r.get('review_at')})",
            [r["builder_status"]] + [f"{p['source']}: {p['builder_status']}" for p in r.get("parts", [])],
            r.get("title"), r.get("owners"), r.get("root_cause"),
            [r.get("correction", "")] + [f"`{c}`" for c in r.get("code", [])],
            r.get("negative_tests", []), r.get("production_evidence", []), r.get("limitations", []))) + " |")
    return "\n".join(out) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out-dir", default="candidates/integration")
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args(argv)
    rows, problems = load()
    if a.check:
        for p in problems:
            print(p)
        print(f"{len(rows)} findings, {len(problems)} problems")
        return 1 if problems else 0
    out = ROOT / a.out_dir
    (out / "phase1-finding-register.md").write_text(render(rows, problems), encoding="utf-8")
    (out / "phase1-finding-register.json").write_text(
        json.dumps({"findings": rows, "problems": problems}, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(f"{len(rows)} findings, {len(problems)} problems")
    return 0


if __name__ == "__main__":
    sys.exit(main())
