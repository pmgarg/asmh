#!/usr/bin/env python3
"""Explicit requirement -> acceptance test -> evidence mapping of one phase (checkpoint 23 review CP23-01).

The mapping file (candidates/integration/phase1-requirement-map.json, format `asmh-requirement-map/1`) is the ONLY
source of "which test proves which acceptance test" for tools/requirement_checklist.py. Nothing is grepped at
checklist time: a mention of an AT id in a comment, a file header, a register or a docstring of an unrelated function
proves nothing.

How the first version was built (`seed`): for every frozen acceptance test (AT) of the phase, the test FUNCTIONS whose
name, docstring or body (string constants: comments are not in the syntax tree) name that AT are proposed as
candidate nodes. A module docstring/header naming an AT proposes nothing. A builder then reads each proposed test
against the AT pass condition and the required evidence level and records a builder verdict with its reasoning; a
node can also be added by hand (basis HAND_CHECKED, with the reason). Seeding never sets a verdict that validates a
row: unread nodes stay `basis: REFERENCES_AT` with `builder_verdict: UNREVIEWED`.

Per AT the entry records:
  evidence_kind     TEST (pytest node ids), ANALYSIS (a measured-data artefact) or INSPECTION (an artefact path +
                    the inspection test nodes), DEMONSTRATION (TEST nodes that demonstrate it)
  required_level    COMPONENT, COMPOSED (the production ControlPlane call path) or REAL (real runtime: microVM/KVM,
                    real model, real repository settings)
  provided_level    the level the mapped evidence actually provides (never above what the nodes do)
  positive / negative   node ids of the accepting and the refusing cases
  code_paths        production files exercised
  builder_verdict   PROVES | PARTIAL | DOES_NOT_PROVE | UNREVIEWED, with `verdict_reason`
  independent_verdict   always null here: only the independent reviewer sets it (ACCEPTED is never a builder value)
  limitations, blocked_on (CODE, KVM, OWNER, CR, PHASE, REVIEW)
  unreviewed_candidates   the story's register tests that nobody has read against this AT (never counted)
  review            how the builder checked it (docstring + assertions, or the body read)

  python tools/requirement_map.py seed  [--out candidates/integration/phase1-requirement-map.seed.json]
  python tools/requirement_map.py check [--map candidates/integration/phase1-requirement-map.json]
"""
from __future__ import annotations

import argparse
import ast
import csv
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RTM = ROOT / "design/baseline/07-rtm.csv"
AT_CATALOGUE = ROOT / "design/baseline/09-acceptance-tests.md"
BACKLOG = ROOT / "design/baseline/tools/source-data/backlog.yaml"
MAP = ROOT / "candidates/integration/phase1-requirement-map.json"
FORMAT = "asmh-requirement-map/1"
TEST_ROOTS = ("tests", "acceptance")
COLLECTED = ("tests/dev", "acceptance")       # pytest testpaths (pyproject) run by tools/run_tests.py in CI
AT_RE = re.compile(r"AT-(?:FR|NFR)-[A-Z]+-[0-9]+[a-z]?")
NAME_RE = re.compile(r"at_(n?fr)_([a-z]+)_([0-9]+)")
LEVELS = ("COMPONENT", "COMPOSED", "REAL")
KINDS = ("TEST", "ANALYSIS", "INSPECTION", "DEMONSTRATION")
VERDICTS = ("PROVES", "PARTIAL", "DOES_NOT_PROVE", "UNREVIEWED")
BLOCKERS = ("CODE", "KVM", "OWNER", "CR", "PHASE", "REVIEW")
STORY_RE = re.compile(r"S[0-9]+\.[0-9]+\.[0-9]+")


# ------------------------------------------------------------------------------------------------ frozen inputs
def frozen_requirements(phase: str = "1", rtm: Path = RTM) -> list[dict]:
    with rtm.open(encoding="utf-8") as f:
        return [r for r in csv.DictReader(f) if r["phase"].strip() == phase]


def frozen_acceptance_tests(path: Path = AT_CATALOGUE) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        m = re.match(r"\| (AT-\S+) \| (Yes|No) \| (\S+) \| ([^|]*) \| (\w+) \| (.*) \|$", line)
        if m:
            out[m.group(1)] = {"mc": m.group(2), "phase": m.group(3), "stories": m.group(4).split(),
                               "method": m.group(5), "pass_condition": m.group(6).strip()}
    return out


def backlog_story_ids(path: Path = BACKLOG) -> set[str]:
    import yaml
    d = yaml.safe_load(path.read_text(encoding="utf-8"))
    return {str(s["id"]) for ph in d["phases"] for ep in ph.get("epics") or [] for s in ep.get("stories") or []}


# ------------------------------------------------------------------------------------------------ test discovery
def _at_from_name(name: str) -> set[str]:
    return {f"AT-{a.upper()}-{b.upper()}-{c}" for a, b, c in NAME_RE.findall(name)}


def _strings(node: ast.AST) -> list[str]:
    return [n.value for n in ast.walk(node) if isinstance(n, ast.Constant) and isinstance(n.value, str)]


def test_functions(root: Path = ROOT, roots=TEST_ROOTS) -> dict[str, dict]:
    """Every test function (module level or in a Test* class) under the test roots: node id -> facts.
    `ats` = AT ids named by the function itself (its name, its docstring or a string in its body); comments and the
    module docstring are not part of it. `collected` = pytest collects it in CI (tests/dev or acceptance, test_*.py)."""
    out: dict[str, dict] = {}
    for tr in roots:
        base = root / tr
        if not base.is_dir():
            continue
        for p in sorted(base.rglob("*.py")):
            rel = p.relative_to(root).as_posix()
            try:
                tree = ast.parse(p.read_text(encoding="utf-8"))
            except (SyntaxError, UnicodeDecodeError):
                continue
            collected = p.name.startswith("test_") and any(rel.startswith(c + "/") for c in COLLECTED)

            def visit(body, prefix):
                for n in body:
                    if isinstance(n, ast.ClassDef) and n.name.startswith("Test"):
                        visit(n.body, prefix + [n.name])
                    elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name.startswith("test_"):
                        doc = ast.get_docstring(n) or ""
                        ats = _at_from_name(n.name) | set(AT_RE.findall(" ".join(_strings(n))))
                        out["::".join([rel, *prefix, n.name])] = {
                            "file": rel, "function": n.name, "ats": sorted(ats), "doc": doc,
                            "collected": collected, "line": n.lineno}
            visit(tree.body, [])
    return out


def node_exists(node: str, funcs: dict[str, dict]) -> bool:
    return node.split("[", 1)[0] in funcs


# ------------------------------------------------------------------------------------------------ seed
def level_hint(info: dict) -> str:
    d = (info["doc"] + " " + info["function"]).lower()
    if info["file"].startswith("tests/dev/kvm_") or "microvm" in d and "real" in d:
        return "REAL"
    if any(w in d for w in ("composed", "controlplane", "control plane", "production path", "end to end",
                             "end-to-end")) and "(component)" not in d:
        return "COMPOSED"
    return "COMPONENT"


NEG_WORDS = ("refus", "reject", "denied", "deny", "denies", "never", "not_", "_no_", "fails", "fail_", "invalid",
             "tamper", "forged", "blocked", "cannot", "without", "missing", "stale", "unknown", "wrong", "bad_",
             "escape", "leak", "breaks", "caught", "detect")


def polarity(info: dict) -> str:
    return "negative" if any(w in info["function"] for w in NEG_WORDS) else "positive"


def seed(phase: str = "1") -> dict:
    funcs = test_functions()
    cat = frozen_acceptance_tests()
    by_at: dict[str, list[str]] = {}
    for nid, f in funcs.items():
        for a in f["ats"]:
            by_at.setdefault(a, []).append(nid)
    rows = []
    for r in frozen_requirements(phase):
        ats = []
        for a in r["test_id"].split():
            nodes = sorted(by_at.get(a, []))
            ats.append({
                "id": a, "method": cat[a]["method"], "pass_condition": cat[a]["pass_condition"],
                "evidence_kind": {"Test": "TEST", "Analysis": "ANALYSIS", "Inspection": "INSPECTION",
                                  "Demonstration": "DEMONSTRATION"}[cat[a]["method"]],
                "required_level": "COMPONENT", "provided_level": None,
                "nodes": [{"id": n, "basis": "REFERENCES_AT", "level": level_hint(funcs[n]),
                           "polarity": polarity(funcs[n])} for n in nodes],
                "positive": [n for n in nodes if polarity(funcs[n]) == "positive"],
                "negative": [n for n in nodes if polarity(funcs[n]) == "negative"],
                "artefacts": [], "code_paths": [], "builder_verdict": "UNREVIEWED", "verdict_reason": "",
                "independent_verdict": None, "limitations": [], "blocked_on": None})
        rows.append({"requirement": r["req_id"], "clause": r["requirement"], "mandatory": r["mc"] == "Yes",
                     "stories": r["stories"].split(), "acceptance_tests": ats, "deferral": None})
    return {"format": FORMAT, "version": 0, "phase": phase, "rows": rows}


# ------------------------------------------------------------------------------------------------ validation
def sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def validate(m, phase: str = "1", funcs: dict | None = None, root: Path = ROOT, rtm: Path = RTM,
             catalogue: Path = AT_CATALOGUE, stories: set[str] | None = None) -> tuple[dict[str, list[str]], list[str]]:
    """Structural and frozen-baseline checks of a mapping. Returns (per-requirement errors, global errors). A row with
    any error is malformed: the checklist never shows it above IMPLEMENTED (fail closed)."""
    glob: list[str] = []
    per: dict[str, list[str]] = {}
    if not isinstance(m, dict) or m.get("format") != FORMAT:
        return {}, [f"mapping format is not {FORMAT}"]
    if not isinstance(m.get("version"), int) or m["version"] < 1:
        glob.append("mapping has no version (int >= 1)")
    rows = m.get("rows")
    if not isinstance(rows, list) or not rows:
        return {}, glob + ["mapping has no rows"]
    funcs = test_functions(root) if funcs is None else funcs
    frozen = {r["req_id"]: r for r in frozen_requirements(phase, rtm)}
    cat = frozen_acceptance_tests(catalogue)
    known_stories = backlog_story_ids() if stories is None else stories
    seen_req: dict[str, int] = {}
    seen_at: dict[str, str] = {}
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("requirement"), str):
            glob.append(f"malformed row {str(row)[:80]}")
            continue
        rid = row["requirement"]
        err = per.setdefault(rid, [])
        seen_req[rid] = seen_req.get(rid, 0) + 1
        if seen_req[rid] > 1:
            err.append("requirement listed more than once in the mapping")
        f = frozen.get(rid)
        if f is None:
            err.append("requirement is not a frozen phase requirement")
            continue
        if row.get("clause") != f["requirement"]:
            err.append("clause text differs from the frozen RTM")
        if row.get("mandatory") is not (f["mc"] == "Yes"):
            err.append(f"mandatory flag {row.get('mandatory')!r} differs from the frozen RTM MC={f['mc']} "
                       "(a mandatory control cannot be recorded as optional)")
        st = row.get("stories")
        if not isinstance(st, list) or not st:
            err.append("no story mapped")
        else:
            if sorted(st) != sorted(f["stories"].split()):
                err.append(f"stories {st} differ from the frozen RTM {f['stories'].split()}")
            for s in st:
                if not isinstance(s, str) or not STORY_RE.fullmatch(s):
                    err.append(f"ambiguous or malformed story id {s!r}")
                elif s not in known_stories:
                    err.append(f"story {s} is not in the frozen backlog")
        ats = row.get("acceptance_tests")
        want = f["test_id"].split()
        if not isinstance(ats, list) or not ats:
            err.append("no acceptance test mapped (empty mapping)")
            continue
        ids = [a.get("id") if isinstance(a, dict) else None for a in ats]
        if len(ids) != len(set(ids)):
            err.append(f"duplicate acceptance test in the row: {ids}")
        if sorted(i for i in ids if i) != sorted(want):
            err.append(f"acceptance tests {ids} differ from the frozen RTM {want}")
        for a in ats:
            if not isinstance(a, dict) or a.get("id") not in cat:
                err.append(f"unknown or malformed acceptance test entry {str(a)[:60]}")
                continue
            aid = a["id"]
            if aid in seen_at and seen_at[aid] != rid:
                err.append(f"{aid} is also mapped under {seen_at[aid]}")
            seen_at[aid] = rid
            err.extend(f"{aid}: {e}" for e in validate_at(a, cat[aid], funcs, root))
        if row.get("accepted") or row.get("status") == "ACCEPTED":
            err.append("ACCEPTED is never a builder value")
    for rid in frozen:
        if rid not in seen_req:
            per.setdefault(rid, []).append("requirement missing from the mapping")
    return per, glob


def validate_at(a: dict, frozen_at: dict, funcs: dict, root: Path) -> list[str]:
    e: list[str] = []
    kind = a.get("evidence_kind")
    want_kind = {"Test": "TEST", "Analysis": "ANALYSIS", "Inspection": "INSPECTION",
                 "Demonstration": "DEMONSTRATION"}[frozen_at["method"]]
    if kind != want_kind:
        e.append(f"evidence kind {kind!r} differs from the frozen method {frozen_at['method']}")
    if a.get("pass_condition") != frozen_at["pass_condition"]:
        e.append("pass condition differs from the frozen catalogue")
    if a.get("required_level") not in LEVELS:
        e.append(f"required level {a.get('required_level')!r} not one of {LEVELS}")
    if a.get("provided_level") not in LEVELS + (None,):
        e.append(f"provided level {a.get('provided_level')!r} not one of {LEVELS}")
    if a.get("builder_verdict") not in VERDICTS:
        e.append(f"builder verdict {a.get('builder_verdict')!r} not one of {VERDICTS}")
    if a.get("builder_verdict") in ("PROVES", "PARTIAL", "DOES_NOT_PROVE") and not str(a.get("verdict_reason") or "").strip():
        e.append("a builder verdict without its reasoning")
    if a.get("independent_verdict") is not None:
        e.append("independent_verdict is set by the independent reviewer only")
    if a.get("blocked_on") not in BLOCKERS + (None,):
        e.append(f"blocked_on {a.get('blocked_on')!r} not one of {BLOCKERS}")
    nodes = a.get("nodes")
    if not isinstance(nodes, list):
        return e + ["nodes is not a list"]
    ids = []
    for n in nodes:
        if not isinstance(n, dict) or not isinstance(n.get("id"), str):
            e.append(f"malformed node {str(n)[:60]}")
            continue
        ids.append(n["id"])
        f = funcs.get(n["id"].split("[", 1)[0])
        if f is None:
            e.append(f"node {n['id']} is not a test function in the tree")
            continue
        if n.get("level") not in LEVELS:
            e.append(f"node {n['id']} level {n.get('level')!r} not one of {LEVELS}")
        basis = n.get("basis")
        if basis == "REFERENCES_AT":
            if a["id"] not in f["ats"]:
                e.append(f"node {n['id']} claims to reference {a['id']} but the function does not name it "
                         "(a comment, file header or another function's text proves nothing)")
        elif basis == "HAND_CHECKED":
            if not str(n.get("reason") or "").strip():
                e.append(f"node {n['id']} hand-checked without a reason")
        else:
            e.append(f"node {n['id']} basis {basis!r} not REFERENCES_AT or HAND_CHECKED")
    if len(ids) != len(set(ids)):
        e.append("duplicate node in the acceptance test")
    lv = [n.get("level") for n in nodes if isinstance(n, dict) and n.get("level") in LEVELS]
    claim = a.get("provided_level")
    if claim in LEVELS and (not lv or LEVELS.index(claim) > max(LEVELS.index(x) for x in lv)):
        e.append(f"provided level {claim} claims more than its nodes give "
                 f"({max(lv, key=LEVELS.index) if lv else 'no node'})")
    for pol in ("positive", "negative"):
        for x in a.get(pol) or []:
            if x not in ids:
                e.append(f"{pol} case {x} is not one of the mapped nodes")
    for art in a.get("artefacts") or []:
        if not isinstance(art, dict) or not art.get("path"):
            e.append(f"malformed artefact {str(art)[:60]}")
            continue
        p = (root / art["path"]).resolve()
        if not p.is_relative_to(root.resolve()) or not p.is_file():
            e.append(f"artefact {art['path']} is not a file in the tree")
        elif art.get("sha256") and sha256_file(p) != art["sha256"]:
            e.append(f"artefact {art['path']} digest differs from the mapping")
    if not all(isinstance(x, str) for x in a.get("unreviewed_candidates") or []):
        e.append("unreviewed_candidates must be node id strings (they are never counted)")
    for c in a.get("code_paths") or []:
        if not (root / c).exists():
            e.append(f"code path {c} does not exist")
    return e


def load(path: Path = MAP):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as ex:
        return {"format": None, "error": str(ex)}


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=("seed", "check"))
    ap.add_argument("--phase", default="1")
    ap.add_argument("--out", type=Path, default=MAP.with_suffix(".seed.json"))
    ap.add_argument("--map", type=Path, default=MAP)
    a = ap.parse_args(argv)
    if a.cmd == "seed":
        a.out.write_text(json.dumps(seed(a.phase), indent=1) + "\n", encoding="utf-8")
        return 0
    per, glob = validate(load(a.map), a.phase)
    bad = {k: v for k, v in per.items() if v}
    print(json.dumps({"global": glob, "rows_with_errors": bad}, indent=1))
    return 1 if glob or bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
