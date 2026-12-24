#!/usr/bin/env python3
"""Explicit requirement -> acceptance test -> evidence mapping of one phase (checkpoint 23 review CP23-01).

The mapping file (candidates/integration/phase1-requirement-map.json, format `asmh-requirement-map/2`) is the ONLY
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
  positive / negative   the accepting and the refusing cases, each {node, scenario, case}: the test node, the scenario
                    slug of ONE marked assertion in it (`# AT-..: POSITIVE|NEGATIVE <scenario>`; null = not identified,
                    never enough to validate) and the exact case id of a parametrised node (format 2, CP24-01; see
                    "proof semantics" below)
  composition_roots (map level) the production composition-root symbols ("module:Symbol") a COMPOSED/REAL node's
                    test must reach (effective_level)
  code_paths        production files exercised
  builder_verdict   PROVES | PARTIAL | DOES_NOT_PROVE | UNREVIEWED, with `verdict_reason`
  independent_verdict   always null here: only the independent reviewer sets it (ACCEPTED is never a builder value)
  limitations, blocked_on (CODE, KVM, OWNER, CR, PHASE, REVIEW)
  deferred_parts    optional [{clause_part, cr, owner_authorization, milestone}]: parts of the AT's clause that an
                    APPROVED CR defers to a later milestone (verdict PARTIAL, blocked_on PHASE; checked by the checklist,
                    which reports each part "deferred ..., not tested" and never as passed)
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
import io
import json
import re
import sys
import tokenize
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RTM = ROOT / "design/baseline/07-rtm.csv"
AT_CATALOGUE = ROOT / "design/baseline/09-acceptance-tests.md"
BACKLOG = ROOT / "design/baseline/tools/source-data/backlog.yaml"
MAP = ROOT / "candidates/integration/phase1-requirement-map.json"
FORMAT = "asmh-requirement-map/2"
TEST_ROOTS = ("tests", "acceptance")
COLLECTED = ("tests/dev", "acceptance")       # pytest testpaths (pyproject) run by tools/run_tests.py in CI
AT_RE = re.compile(r"AT-(?:FR|NFR)-[A-Z]+-[0-9]+[a-z]?")
NAME_RE = re.compile(r"at_(n?fr)_([a-z]+)_([0-9]+)")
LEVELS = ("COMPONENT", "COMPOSED", "REAL")
KINDS = ("TEST", "ANALYSIS", "INSPECTION", "DEMONSTRATION")
VERDICTS = ("PROVES", "PARTIAL", "DOES_NOT_PROVE", "UNREVIEWED")
BLOCKERS = ("CODE", "KVM", "OWNER", "CR", "PHASE", "REVIEW")
STORY_RE = re.compile(r"S[0-9]+\.[0-9]+\.[0-9]+")


def _re():
    """tools/requirement_execution.py (the KVM workflow registry and node names live with the evidence they name)."""
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import requirement_execution
    return requirement_execution


def kvm_node_errors(n: dict, at_id: str) -> list[str]:
    """CP25-06: a node `kvm:<workflow>:<cell>` names a cell of a KVM workflow run (tools/requirement_execution.py
    KVM_WORKFLOWS); it is executed only by a passing ingested KVM record. Level REAL, basis KVM_CELL with the reason
    the cell proves the AT; a role-sandbox cell is the AT's own verdict (its id), eval-trial / verify-executor cells
    the run's verdict or a named selftest cell."""
    RE = _re()
    nid = n["id"]
    k = RE.kvm_node(nid)
    if k is None:
        return [f"node {nid} is not a KVM workflow cell kvm:<workflow>:<cell> of a KVM workflow "
                f"({', '.join(sorted(RE.KVM_WORKFLOWS))})"]
    e = []
    if n.get("level") != "REAL":
        e.append(f"node {nid}: a KVM cell is level REAL (found {n.get('level')!r})")
    if n.get("basis") != "KVM_CELL" or not str(n.get("reason") or "").strip():
        e.append(f"node {nid}: a KVM cell has basis KVM_CELL and the reason it proves {at_id}")
    wf, cell = k
    if wf == "kvm-role-sandbox" and cell not in (at_id, "verdict"):
        e.append(f"node {nid}: a role-sandbox cell is the acceptance test's own id ({at_id}) or verdict")
    if wf == "kvm-eval-trial" and cell != "verdict":
        e.append(f"node {nid}: the eval trial's tests are mapped by their pytest node id (tests/dev/kvm_*.py); its "
                 "only cell is verdict")
    return e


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


def _is_parametrize(dec: ast.AST) -> bool:
    d = dec.func if isinstance(dec, ast.Call) else dec
    return isinstance(d, ast.Attribute) and d.attr == "parametrize" or isinstance(d, ast.Name) and d.id == "parametrize"


def test_functions(root: Path = ROOT, roots=TEST_ROOTS) -> dict[str, dict]:
    """Every test function (module level or in a Test* class) under the test roots: node id -> facts.
    `ats` = AT ids named by the function itself (its name, its docstring or a string in its body); comments and the
    module docstring are not part of it. `collected` = pytest collects it in CI (tests/dev or acceptance, test_*.py).
    `parametrized` = a parametrize decorator on the function or its Test* class (a fixture with params is found from
    the CI results instead: see assess_evidence)."""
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

            def visit(body, prefix, cls_param):
                for n in body:
                    if isinstance(n, ast.ClassDef) and n.name.startswith("Test"):
                        visit(n.body, prefix + [n.name], cls_param or any(_is_parametrize(d) for d in n.decorator_list))
                    elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name.startswith("test_"):
                        doc = ast.get_docstring(n) or ""
                        ats = _at_from_name(n.name) | set(AT_RE.findall(" ".join(_strings(n))))
                        out["::".join([rel, *prefix, n.name])] = {
                            "file": rel, "function": n.name, "ats": sorted(ats), "doc": doc,
                            "collected": collected, "line": n.lineno, "end_line": n.end_lineno,
                            "qualname": [*prefix, n.name], "params": [a.arg for a in n.args.args],
                            "parametrized": cls_param or any(_is_parametrize(d) for d in n.decorator_list)}
            visit(tree.body, [], False)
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
                "positive": [{"node": n, "scenario": None, "case": None} for n in nodes
                             if polarity(funcs[n]) == "positive"],
                "negative": [{"node": n, "scenario": None, "case": None} for n in nodes
                             if polarity(funcs[n]) == "negative"],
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
    # partial deferral (owner decision 2, 2026-12-23, CR-0037: release parts tested in phase 4): a named part of the
    # AT's clause deferred by an APPROVED CR (checked by the checklist). Only on a PARTIAL verdict blocked on PHASE: a
    # deferred part is never part of a PROVES claim and never reported as passed.
    parts = a.get("deferred_parts")
    if parts is not None:
        if not isinstance(parts, list) or not parts:
            e.append("deferred_parts must be a non-empty list when present")
        else:
            for x in parts:
                if not isinstance(x, dict) or set(x) != {"clause_part", "cr", "owner_authorization", "milestone"} \
                        or any(not isinstance(v, str) or not v.strip() for v in x.values()):
                    e.append(f"deferred part {str(x)[:80]} needs exactly clause_part, cr, owner_authorization, milestone")
        if a.get("builder_verdict") != "PARTIAL" or a.get("blocked_on") != "PHASE":
            e.append("deferred_parts need builder_verdict PARTIAL and blocked_on PHASE")
    nodes = a.get("nodes")
    if not isinstance(nodes, list):
        return e + ["nodes is not a list"]
    ids = []
    for n in nodes:
        if not isinstance(n, dict) or not isinstance(n.get("id"), str):
            e.append(f"malformed node {str(n)[:60]}")
            continue
        ids.append(n["id"])
        if n["id"].startswith("kvm:"):
            e.extend(kvm_node_errors(n, a["id"]))
            continue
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
    e.extend(evidence_errors(a, funcs, root))
    for art in a.get("artefacts") or []:
        measured = isinstance(art, dict) and art.get("kind") == "MEASURED_DATA"
        if not isinstance(art, dict) or not (art.get("path") or measured):
            e.append(f"malformed artefact {str(art)[:60]}")
            continue
        if measured:
            # the producing STEP, never a run (the run follows the map's commit); the checklist finds the member in
            # the candidate's digest-checked artifact and records its digest; path + sha256, when given, must match
            pb = art.get("produced_by")
            if not isinstance(pb, dict) or \
                    any(not isinstance(pb.get(k), str) or not pb[k] for k in ("workflow", "artifact_name", "member")):
                e.append(f"measured data {art.get('path')} names no producing CI/KVM step (produced_by: the workflow, "
                         "its artifact name and the artifact member that holds the measured data)")
            if bool(art.get("path")) != bool(art.get("sha256")):
                e.append(f"measured data {art.get('path')}: give both path and sha256 of the stored copy, or neither")
            if not art.get("path"):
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


# ------------------------------------------------------------------------------------------------ proof semantics
# Checkpoint 24 review CP24-01: a builder label (REAL, positive, negative) is not evidence. What the checklist now
# checks in the test SOURCE (format asmh-requirement-map/2):
#   * every positive / negative case is {"node", "scenario", "case"}: a mapped test node, the scenario slug of ONE
#     assertion inside that function, and (for a parametrised node) the exact case id. The assertion is identified by
#     a marker in a comment on a line of the assertion statement itself (anywhere in the comment):
#         assert outcome == "DENY"          # AT-FR-CP-01: NEGATIVE direct-store-write-denied
#         with pytest.raises(PolicyDenied):  # AT-FR-CP-01: NEGATIVE evidence-store-write-refused
#     An assertion statement is an `assert` (not of a constant) or a `with pytest.raises(...)` header, in the function
#     or in a nested def the function calls by name; a marker on any other line (a docstring, a call, a nested def that
#     is never called, the with body) identifies nothing. CP25-03: only REACHABLE statements count (see _statements:
#     not under a constant-false / TYPE_CHECKING condition, not after return/raise/continue/break/pytest.fail in the
#     same block, not in a def called only from dead code); not one whose failure is swallowed (cold review 26: in a
#     try whose handler catches AssertionError/Exception/BaseException/bare without re-raising, under
#     pytest.raises(AssertionError...) or contextlib.suppress(...): see swallowed); and the checklist further requires
#     the runtime record that the marked statement executed in the CI run
#     (tools/requirement_execution.scenario_hit_problem). Positive and negative cases
#     must name DIFFERENT assertion statements: one test may carry both polarities only through distinct, separately
#     marked assertions. A bare node id string names no assertion and is refused.
#   * a node's COMPOSED / REAL level counts only when the test composes the production entry: the function (its body,
#     a fixture it requests, or a module-level helper it calls, transitively through tests.* helper modules) uses a
#     production composition-root symbol listed in the map's `composition_roots` ("module:Symbol"), in reachable code
#     (CP25-03: an import under `if False:` / TYPE_CHECKING or after a return composes nothing). A module-level
#     declaration or a docstring proves nothing. The checklist further requires the CI run's record of a root call. REAL further needs a passing KVM record (see effective_level).
MARKER_RE = re.compile(r"(?<![A-Za-z0-9-])(AT-(?:FR|NFR)-[A-Z]+-[0-9]+[a-z]?): (POSITIVE|NEGATIVE) "
                       r"([a-z0-9][a-z0-9-]{2,80})(?![a-z0-9-])")
SCENARIO_RE = re.compile(r"[a-z0-9][a-z0-9-]{2,80}")
POLARITY = {"positive": "POSITIVE", "negative": "NEGATIVE"}
_SRC_CACHE: dict[tuple, tuple] = {}


def _source(path: Path):
    """(ast tree, {line: comment text}) of a Python file, cached by path, mtime and size; None if unreadable."""
    try:
        st = path.stat()
    except OSError:
        return None
    key = (str(path), st.st_mtime_ns, st.st_size)
    if key not in _SRC_CACHE:
        try:
            text = path.read_text(encoding="utf-8")
            tree = ast.parse(text)
            comments = {t.start[0]: t.string for t in tokenize.generate_tokens(io.StringIO(text).readline)
                        if t.type == tokenize.COMMENT}
        except (SyntaxError, UnicodeDecodeError, tokenize.TokenError, OSError):
            return None
        _SRC_CACHE[key] = (tree, comments)
    return _SRC_CACHE[key]


def _function_def(tree: ast.Module, qual: list[str]):
    body = tree.body
    for i, name in enumerate(qual):
        hit = next((n for n in body if isinstance(n, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
                    and n.name == name), None)
        if hit is None:
            return None
        if i == len(qual) - 1:
            return hit
        body = hit.body
    return None


# Checkpoint 25 re-review CP25-03: only REACHABLE code identifies an assertion or composes a root. Unreachable:
# the body of a constant-false condition (False, 0, None, "", not <true>, and/or of constants, TYPE_CHECKING), the
# other branch of a constant-true one, every statement after a statement that always leaves its block (return, raise,
# continue, break, `assert <false constant>`, pytest.fail/skip/xfail/exit, sys.exit, os._exit, an if whose taken
# branches all leave, `while True` without a break), a nested def that no reachable statement calls by name, and a
# class body. A with block never "always leaves" (pytest.raises and other context managers swallow exceptions).
ANY_CALLED = None                     # `called` sentinel: every nested def counts (methods of a module-level class)
_EXITS = {("pytest", "fail"), ("pytest", "skip"), ("pytest", "xfail"), ("pytest", "exit"), ("sys", "exit"),
          ("os", "_exit")}


def const_truth(e: ast.AST) -> bool | None:
    """True / False when a condition is constant (TYPE_CHECKING is False at run time), None when unknown."""
    if isinstance(e, ast.Constant):
        return bool(e.value)
    if isinstance(e, ast.Name) and e.id == "TYPE_CHECKING" or isinstance(e, ast.Attribute) and e.attr == "TYPE_CHECKING":
        return False
    if isinstance(e, ast.UnaryOp) and isinstance(e.op, ast.Not):
        v = const_truth(e.operand)
        return None if v is None else not v
    if isinstance(e, ast.BoolOp):
        vals = [const_truth(v) for v in e.values]
        stop = isinstance(e.op, ast.Or)               # Or: any True decides; And: any False decides
        if stop in vals:
            return stop
        return (not stop) if all(v is not None for v in vals) else None
    return None


def _is_exit_call(s: ast.stmt) -> bool:
    if not (isinstance(s, ast.Expr) and isinstance(s.value, ast.Call)):
        return False
    f = s.value.func
    return isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) and (f.value.id, f.attr) in _EXITS


def _has_break(body) -> bool:
    """A `break` of THIS loop in its body (not one of a nested loop, def or class; a nested loop's else counts)."""
    for s in body:
        if isinstance(s, ast.Break):
            return True
        if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if isinstance(s, (ast.For, ast.AsyncFor, ast.While)):
            if _has_break(s.orelse):
                return True
            continue
        if any(_has_break(b) for b in _child_blocks(s)):
            return True
    return False


def _child_blocks(s: ast.stmt):
    out = []
    for f in ("body", "orelse", "finalbody"):
        b = getattr(s, f, None)
        if isinstance(b, list) and b and isinstance(b[0], ast.stmt):
            out.append(b)
    out += [h.body for h in getattr(s, "handlers", None) or []]
    out += [c.body for c in getattr(s, "cases", None) or []]
    return out


def _leaves(s: ast.stmt) -> bool:
    """The statement always leaves its block (nothing after it in the same block runs)."""
    if isinstance(s, (ast.Return, ast.Raise, ast.Continue, ast.Break)) or _is_exit_call(s):
        return True
    if isinstance(s, ast.Assert) and const_truth(s.test) is False:
        return True
    if isinstance(s, ast.If):
        t = const_truth(s.test)
        body, other = _block_leaves(s.body), _block_leaves(s.orelse) if s.orelse else False
        return body if t is True else other if t is False else (body and other)
    if isinstance(s, ast.While):
        return const_truth(s.test) is True and not _has_break(s.body)
    return False


def _block_leaves(body) -> bool:
    for s in body:
        if _leaves(s):
            return True
    return False


def _live_blocks(s: ast.stmt):
    """The child statement blocks of a compound statement that can run."""
    if isinstance(s, ast.If):
        t = const_truth(s.test)
        return [b for b, live in ((s.body, t is not False), (s.orelse, t is not True)) if live]
    if isinstance(s, ast.While):
        t = const_truth(s.test)
        return [s.body, s.orelse] if t is not False else [s.orelse]
    return _child_blocks(s)


def _statements(body, called=frozenset()):
    """Every REACHABLE statement of `body`, descending into the live blocks of compound statements (CP25-03). A
    nested def counts only when it is in `called` (names called by reachable code; ANY_CALLED: all); a nested class
    body never. Statements after one that always leaves the block are unreachable."""
    for s in body:
        yield s
        if isinstance(s, ast.ClassDef):
            pass
        elif isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if called is ANY_CALLED or s.name in called:
                yield from _statements(s.body, called)
        else:
            for b in _live_blocks(s):
                yield from _statements(b, called)
        if _leaves(s):
            return


def _all_statements(body):
    """Every statement of `body`, reachable or not (to tell an unreachable assertion from a non-assertion)."""
    for s in body:
        yield s
        for c in ast.iter_child_nodes(s):
            if isinstance(c, ast.stmt):
                yield from _all_statements([c])
            elif isinstance(c, (ast.ExceptHandler, getattr(ast, "match_case", ast.ExceptHandler))):
                yield from _all_statements(c.body)


def own_expressions(s: ast.stmt):
    """The expression nodes a statement itself evaluates (not those of its child statements; for a def: its
    decorators, defaults and annotations, which run at definition time, not its body)."""
    for c in ast.iter_child_nodes(s):
        if isinstance(c, ast.stmt):
            continue
        if isinstance(c, ast.ExceptHandler):
            if c.type is not None:
                yield from ast.walk(c.type)
            continue
        if isinstance(c, getattr(ast, "match_case", ())):
            yield from ast.walk(c.pattern)
            if c.guard is not None:
                yield from ast.walk(c.guard)
            continue
        yield from ast.walk(c)


def reachable(body, called=frozenset()) -> list:
    """The reachable statements of a function body: the nested defs that reachable code calls by name are added until
    nothing changes (a def called only from dead code, or only from itself, stays unreachable)."""
    if called is ANY_CALLED:
        return list(_statements(body, ANY_CALLED))
    called = frozenset(called)
    while True:
        stmts = list(_statements(body, called))
        names = frozenset(n.func.id for s in stmts for n in own_expressions(s)
                          if isinstance(n, ast.Call) and isinstance(n.func, ast.Name))
        if names <= called:
            return stmts
        called |= names


def _called_names(fn: ast.AST) -> frozenset:
    """Names called by name in the reachable code of a function (CP25-03: not from dead code)."""
    return frozenset(n.func.id for s in reachable(fn.body) for n in own_expressions(s)
                     if isinstance(n, ast.Call) and isinstance(n.func, ast.Name))


def _is_raises(call: ast.AST) -> bool:
    if not isinstance(call, ast.Call):
        return False
    f = call.func
    return isinstance(f, ast.Attribute) and f.attr == "raises" or isinstance(f, ast.Name) and f.id == "raises"


def _assertion_kind(s: ast.stmt, line: int) -> str | None:
    if isinstance(s, ast.Assert) and not isinstance(s.test, ast.Constant):
        return "assert"
    if isinstance(s, (ast.With, ast.AsyncWith)) and any(_is_raises(i.context_expr) for i in s.items) \
            and line < s.body[0].lineno:
        return "raises"
    return None


# Checkpoint 26 cold review (CP25-03 residual): an assertion whose FAILURE is swallowed proves nothing even when it
# runs (the runtime hit record shows the line ran, not that it held). Refused like an unreachable marker: a marked
# statement lexically inside the body of
#   * a try whose handler catches it - bare except, or a type naming AssertionError / Exception / BaseException (for a
#     `with pytest.raises` header, whose failure is pytest's Failed, a BaseException: bare, BaseException, Failed,
#     OutcomeException) - and does not always fail (raise / pytest.fail / assert <false constant> on every path);
#   * a try whose finally block always leaves by return / break / continue (that discards any exception);
#   * `with pytest.raises(X)` (the body only), X catching it as above;
#   * `with contextlib.suppress(X)` / `with suppress(X)`, X catching it as above;
# or inside a nested def that is called (by name, transitively) from such a place. Exception names are read
# syntactically (a name or attribute ending in the class name, or a tuple of them): an alias bound to AssertionError
# under another name is not recognised (residual).
_CATCHES = {"assert": frozenset({"AssertionError", "Exception", "BaseException"}),
            "raises": frozenset({"BaseException", "Failed", "OutcomeException"})}


def _catches(t: ast.AST | None, kind: str) -> bool:
    """An except clause type / pytest.raises / suppress argument that catches the failure of a `kind` assertion."""
    if t is None:
        return True                                   # a bare except
    if isinstance(t, ast.Tuple):
        return any(_catches(e, kind) for e in t.elts)
    name = t.id if isinstance(t, ast.Name) else t.attr if isinstance(t, ast.Attribute) else None
    return name in _CATCHES[kind]


def _block_fails(body) -> bool:
    """Every path through the block ends in a failure (raise, pytest.fail, assert <false constant>) before anything
    else that leaves it."""
    for s in body:
        if isinstance(s, ast.Raise) or isinstance(s, ast.Assert) and const_truth(s.test) is False:
            return True
        if isinstance(s, ast.Expr) and isinstance(s.value, ast.Call) and isinstance(s.value.func, ast.Attribute) \
                and isinstance(s.value.func.value, ast.Name) and (s.value.func.value.id, s.value.func.attr) == \
                ("pytest", "fail"):
            return True
        if isinstance(s, ast.If) and s.orelse and _block_fails(s.body) and _block_fails(s.orelse):
            return True
        if _leaves(s):
            return False
    return False


def _finally_discards(s: ast.stmt) -> bool:
    for f in getattr(s, "finalbody", None) or []:
        if isinstance(f, (ast.Return, ast.Break, ast.Continue)):
            return True
        if _leaves(f):
            return False
    return False


def _call_name(c: ast.AST) -> str | None:
    f = c.func if isinstance(c, ast.Call) else None
    return f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else None


def _swallow_reason(s: ast.stmt, block: list, kind: str) -> str | None:
    """Why the child block `block` of compound statement `s` swallows the failure of a `kind` assertion, or None."""
    if isinstance(s, (ast.Try, getattr(ast, "TryStar", ast.Try))):
        if block is s.body:
            for h in s.handlers:
                if _catches(h.type, kind) and not _block_fails(h.body):
                    what = "a bare except" if h.type is None else f"except {ast.unparse(h.type)}"
                    return f"{what} (line {h.lineno}) that does not re-raise"
        if block is not s.finalbody and _finally_discards(s):
            return f"a finally block (try at line {s.lineno}) that returns, breaks or continues"
        return None
    if isinstance(s, (ast.With, ast.AsyncWith)) and block is s.body:
        for it in s.items:
            c = it.context_expr
            if not isinstance(c, ast.Call):
                continue
            name = _call_name(c)
            if _is_raises(c):
                exp = c.args[0] if c.args else next((k.value for k in c.keywords if k.arg == "expected_exception"),
                                                    None)
                if exp is not None and _catches(exp, kind):
                    return f"with pytest.raises({ast.unparse(exp)}) (line {s.lineno})"
            elif name == "suppress" and any(_catches(a, kind) for a in c.args):
                return f"with {ast.unparse(c)} (line {s.lineno})"
    return None


def swallowed(fn: ast.AST, kind: str) -> dict:
    """{id(statement): reason} for every statement of the function whose `kind` assertion failure would be swallowed
    (the rules above), nested defs called from a swallowing place included (transitively, by name)."""
    out: dict[int, str] = {}
    defs: dict[str, list] = {}

    def walk(body, why):
        for s in body:
            if why:
                out[id(s)] = why
            if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)):
                defs.setdefault(s.name, []).append(s)
                walk(s.body, None)                    # its body runs where it is called, not where it is defined
            elif isinstance(s, ast.ClassDef):
                walk(s.body, None)
            else:
                for b in _child_blocks(s):
                    walk(b, why or _swallow_reason(s, b, kind))

    walk(fn.body, None)
    stmts = {id(s): s for s in _all_statements(fn.body)}
    done: set[str] = set()
    while True:
        names = {}
        for sid, why in out.items():
            for n in own_expressions(stmts[sid]):
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in defs \
                        and n.func.id not in done:
                    names.setdefault(n.func.id, f"{n.func.id}() is called under {why}")
        if not names:
            return out
        for name, why in names.items():
            done.add(name)
            for d in defs[name]:
                for s in _all_statements(d.body):
                    out.setdefault(id(s), why)


# Checkpoint 26 re-review CP26-06: a marker that EXECUTED is evidence of control flow, not of assertion sufficiency.
# A marked assertion identifies nothing when, statically, it cannot depend on production behaviour:
#   * its condition is constant or tautological: a constant truth value (const_truth: `assert True`-like, `not 0`,
#     `x or True`), an expression that names nothing (literal-only operands), or a comparison of an expression with
#     itself (`x == x`, `a.f() is a.f()`, also as an operand of `or`);
#   * an `assert` that calls nothing in asmh/ and none of whose names carries DATA FLOW, within the test, from a value
#     produced by a call into asmh/: the result of such a call (or of a call on such a value), a fixture or helper
#     whose own code calls asmh/, a loop variable over / `with .. as` / `except .. as` / walrus binding of one, the
#     ExceptionInfo of a pytest.raises whose body makes such a call, a container a produced value was appended to,
#     or an argument PASSED to such a call (production may write through it: tmp_path, a list, a store); a name of
#     asmh/ itself (a class, an exception type, a constant) is not a produced value;
#   * a `with pytest.raises` whose body calls nothing in asmh/.
# Production is the package `asmh` (imported by absolute name; a look-alike package, a tests.* module of the same
# shape or a test-local class of the same name is not). Data flow is flow-insensitive within the function and its
# called nested defs, by name. This NARROWS the class only: a non-tautological assertion on a produced value can still
# be irrelevant or too weak for the requirement (`assert r is not None`, `len(x) >= 0`), and a value can flow through
# an object it was passed to (residual). Whether the assertion is sufficient for the AT is the independent
# reviewer's judgement (negative mutation, causality of the root call): EVIDENCE_LIMITS, printed by `check` and bound
# into every verdict request (tools/requirement_verdict.request).
PRODUCTION_PACKAGE = "asmh"
EVIDENCE_LIMITS = (
    "A marker hit is evidence of control flow (the marked statement executed in the node), not of assertion "
    "sufficiency. The static checks refuse unreachable, swallowed, constant/tautological and non-causal marked "
    "assertions (no data flow from a value a call into asmh/ produced in the test); this narrows, but does not "
    "close, the class of assertions that prove nothing. Whether each marked assertion is sufficient for its "
    "acceptance test (negative mutation, causality of the root call, no fixture-only proof) is decided by the "
    "independent reviewer, never by this tool.")


# The two design/CI verification tools whose OUTCOME is itself the subject of an acceptance clause ("validate_contracts
# CHK-12 passes", "NT-G09b is detected", "the CI guard rejects a protected-path change"): running one in a subprocess
# (its path named in the argv, directly or through a name assigned from it) is a production-equivalent source. The
# first runs the frozen validator (design/baseline/tools/validate_contracts.py) only after tools/verify_baseline.py
# matches the release manifest; the second is a protected path; both are in the cp27 governance patch.
VERIFICATION_SUBJECTS = ("tools/run_contract_validator.py", "tools/check_protected_paths.py")
_SUBPROCESS_CALLS = frozenset({"run", "check_output", "check_call", "call", "Popen"})


def _names_subject(e: ast.AST, subject_names: set[str]) -> bool:
    """The expression names a verification subject's path: a string constant ending in its file name (alone or with
    its folder), or a name assigned from one."""
    for n in ast.walk(e):
        if isinstance(n, ast.Constant) and isinstance(n.value, str):
            v = n.value.replace("\\", "/")
            if any(v == s or v.endswith("/" + s) or v == s.rsplit("/", 1)[1] for s in VERIFICATION_SUBJECTS):
                return True
        if isinstance(n, ast.Name) and n.id in subject_names:
            return True
    return False


def _subject_run(c: ast.AST, subject_names: set[str]) -> bool:
    """`subprocess.run([sys.executable, .., <verification subject>, ..])` (and check_output / check_call / call /
    Popen): the argv is a literal list whose first element is sys.executable and whose other elements name the
    subject's path (`echo <path>` or a path in an environment variable is not a run of it)."""
    if not isinstance(c, ast.Call) or not c.args:
        return False
    f = c.func
    if not (isinstance(f, ast.Attribute) and f.attr in _SUBPROCESS_CALLS and isinstance(f.value, ast.Name)
            and f.value.id == "subprocess"):
        return False
    argv = c.args[0]
    if not (isinstance(argv, (ast.List, ast.Tuple)) and argv.elts and isinstance(argv.elts[0], ast.Attribute)
            and argv.elts[0].attr == "executable" and isinstance(argv.elts[0].value, ast.Name)
            and argv.elts[0].value.id == "sys"):
        return False
    return any(_names_subject(a, subject_names) for a in argv.elts[1:])


_MENTIONS: dict[int, tuple] = {}


def _mentions_subject(tree: ast.AST) -> bool:
    hit = _MENTIONS.get(id(tree))
    if hit is None or hit[0] is not tree:
        files = tuple(x.rsplit("/", 1)[1] for x in VERIFICATION_SUBJECTS)
        hit = _MENTIONS[id(tree)] = (tree, any(isinstance(n, ast.Constant) and isinstance(n.value, str)
                                               and any(f in n.value for f in files) for n in ast.walk(tree)))
    return hit[1]


def _subject_names(stmts) -> set[str]:
    out: set[str] = set()
    changed = True
    while changed:
        changed = False
        for s in stmts:
            if isinstance(s, (ast.Assign, ast.AnnAssign)) and s.value is not None and _names_subject(s.value, out):
                new = _target_names(s.targets if isinstance(s, ast.Assign) else [s.target]) - out
                out |= new
                changed |= bool(new)
    return out


def _is_production_module(mod: str | None) -> bool:
    return bool(mod) and (mod == PRODUCTION_PACKAGE or mod.startswith(PRODUCTION_PACKAGE + "."))


def _bound_by_production_import(imp: ast.AST, rel: str, root: Path, memo: dict) -> set[str]:
    """Names an import binds to asmh/ (any symbol or module) or to a production name of a tests.* helper module."""
    out: set[str] = set()
    if isinstance(imp, ast.ImportFrom) and imp.level == 0 and imp.module:
        for al in imp.names:
            if al.name == "*":
                continue
            bound = al.asname or al.name
            if _is_production_module(imp.module):
                out.add(bound)
                continue
            helper = _module_path(root, imp.module)
            if helper and helper != rel and al.name in production_names(helper, root, memo):
                out.add(bound)
            sub = _module_path(root, f"{imp.module}.{al.name}")
            if sub and sub != rel:
                out.update(f"{bound}.{n}" for n in production_names(sub, root, memo) if "." not in n)
    elif isinstance(imp, ast.Import):
        for al in imp.names:
            if _is_production_module(al.name):
                out.add(al.asname or al.name.split(".", 1)[0])
            elif al.asname:
                helper = _module_path(root, al.name)
                if helper and helper != rel:
                    out.update(f"{al.asname}.{n}" for n in production_names(helper, root, memo) if "." not in n)
    return out


def production_names(rel: str, root: Path, memo: dict | None = None) -> set[str]:
    """Module-level names of a test / helper / conftest module that are asmh/ or whose own reachable code uses asmh/:
    imports from asmh, names imported from a tests.* helper where they are such names, module-level defs and classes
    whose live code references one, and module-level assignments from one (fixpoint; memoised, no cycles)."""
    memo = {} if memo is None else memo
    if rel in memo:
        return memo[rel]
    memo[rel] = set()
    src = _source(root / rel)
    if src is None:
        return set()
    key = _file_key(root / rel)
    if key in _PROD_CACHE:
        memo[rel] = _PROD_CACHE[key]
        return memo[rel]
    names: set[str] = set()
    top = list(_statements(src[0].body))
    for s in top:
        if isinstance(s, (ast.Import, ast.ImportFrom)):
            names |= _bound_by_production_import(s, rel, root, memo)
    defs = [s for s in top if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]
    live = {id(d): _live_code(d) for d in defs}
    assigns = [s for s in top if isinstance(s, (ast.Assign, ast.AnnAssign)) and s.value is not None]
    mentions = _mentions_subject(src[0])
    subj = _subject_names(top) if mentions else set()
    runs = {id(d): mentions and any(_subject_run(n, subj | _subject_names(live[id(d)])) for st in live[id(d)]
                                    for n in own_expressions(st) if isinstance(n, ast.Call)) for d in defs}
    changed = True
    while changed:
        changed = False
        for d in defs:
            if d.name in names:
                continue
            inner = set()
            for s in live[id(d)]:
                if isinstance(s, (ast.Import, ast.ImportFrom)):
                    inner |= _bound_by_production_import(s, rel, root, memo)
            if inner or runs[id(d)] or _refs(live[id(d)]) & names:
                names.add(d.name)
                changed = True
        for s in assigns:
            if _refs([s]) & names:
                new = _target_names(s.targets if isinstance(s, ast.Assign) else [s.target]) - names
                if new:
                    names |= new
                    changed = True
    memo[rel] = names
    # cached per file identity; a module met again while it is being computed (an import cycle among test helpers)
    # counted as naming nothing, which can only make a name NOT production (fail closed)
    _PROD_CACHE[key] = frozenset(names)
    return names


_PROD_CACHE: dict[tuple, frozenset] = {}


def _file_key(p: Path):
    try:
        st = p.stat()
    except OSError:
        return None
    return (str(p), st.st_mtime_ns, st.st_size)


def _target_names(targets) -> set[str]:
    """The names a binding target writes: plain names, the elements of a tuple/list/starred target, and the base name
    of an attribute or subscript target (`d[k] = v`, `obj.x = v` write into d / obj)."""
    out: set[str] = set()
    for t in targets:
        if t is None:
            continue
        if isinstance(t, ast.Name):
            out.add(t.id)
        elif isinstance(t, (ast.Tuple, ast.List)):
            out |= _target_names(t.elts)
        elif isinstance(t, ast.Starred):
            out |= _target_names([t.value])
        elif isinstance(t, (ast.Attribute, ast.Subscript)):
            b = t.value
            while isinstance(b, (ast.Attribute, ast.Subscript)):
                b = b.value
            if isinstance(b, ast.Name):
                out.add(b.id)
    return out


def _uses(e: ast.AST, names: set[str]) -> bool:
    for n in ast.walk(e):
        if isinstance(n, ast.Name) and n.id in names:
            return True
        if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and f"{n.value.id}.{n.attr}" in names:
            return True
    return False


class _Flow:
    """Production data flow inside one test function (CP26-06). `callables`: names that are asmh/ or call it (imports,
    helpers, fixtures, nested defs); `values`: names holding a value a call into asmh/ produced or received."""

    def __init__(self, fn: ast.AST, f: dict, root: Path):
        memo: dict = {}
        self.rel, self.root, self.memo = f["file"], root, memo
        self.callables = set(production_names(f["file"], root, memo))
        fixtures = set(self.callables)
        for c in _conftests(f["file"], root):
            fixtures |= production_names(c, root, memo)
        a = fn.args
        params = {x.arg for x in a.posonlyargs + a.args + a.kwonlyargs}
        self.values = params & fixtures                 # a fixture whose own code uses asmh/
        src = _source(root / f["file"])
        top = list(_statements(src[0].body)) if src else []
        # test-module helpers (module-level defs, names imported from tests.* modules): a helper HANDED a produced
        # value is a production call (it may call production with its other arguments: _gateway_for(plane, .., ups))
        self.helpers = {s.name for s in top if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef))}
        self.helpers |= {al.asname or al.name for s in top if isinstance(s, ast.ImportFrom) and s.level == 0
                         and s.module and s.module.split(".", 1)[0] in TEST_ROOTS for al in s.names}
        # the function's reachable code, with the nested defs its reachable code names (a callback handed to a thread
        # or a hook runs too): for data flow only - a marker still identifies only a reachable statement
        named: frozenset = frozenset()
        while True:
            self.stmts = reachable(fn.body, named)
            more = frozenset(n.id for st in self.stmts for n in own_expressions(st) if isinstance(n, ast.Name))
            if more <= named:
                break
            named |= more
        self.helpers |= {st.name for st in self.stmts if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef))}
        self.locals = {n.id for st in self.stmts for n in own_expressions(st)
                       if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)} | params
        self.subjects = _subject_names(top) | _subject_names(self.stmts) if src and _mentions_subject(src[0]) \
            else set()
        self._solve()

    def call(self, n: ast.AST) -> bool:
        if not isinstance(n, ast.Call):
            return False
        if _uses(n.func, self.callables | self.values) or _subject_run(n, self.subjects):
            return True
        return isinstance(n.func, ast.Name) and n.func.id in self.helpers and \
            any(_uses(x, self.values) for x in list(n.args) + [k.value for k in n.keywords])

    def calls(self, e: ast.AST) -> bool:
        return any(self.call(n) for n in ast.walk(e))

    def produced(self, e: ast.AST) -> bool:
        return _uses(e, self.values) or self.calls(e)

    def _bind(self, targets, value) -> bool:
        if value is None:
            return False
        if self.produced(value):
            new = _target_names(targets) - self.values
            self.values |= new
            return bool(new)
        if _uses(value, self.callables):                # an alias of an asmh/ name (cls = ControlPlane)
            new = _target_names(targets) - self.callables
            self.callables |= new
            return bool(new)
        return False

    def _solve(self) -> None:
        defs = {s.name: s for s in self.stmts if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef))}
        changed = True
        while changed:
            changed = False
            for s in self.stmts:
                if isinstance(s, ast.Assign):
                    changed |= self._bind(s.targets, s.value)
                elif isinstance(s, (ast.AnnAssign, ast.AugAssign)):
                    changed |= self._bind([s.target], s.value)
                elif isinstance(s, (ast.For, ast.AsyncFor)):
                    changed |= self._bind([s.target], s.iter)
                elif isinstance(s, (ast.With, ast.AsyncWith)):
                    body_calls = any(self.calls(x) for b in [s.body] for st in _all_statements(b)
                                     for x in own_expressions(st))
                    for it in s.items:
                        if it.optional_vars is None:
                            continue
                        if _is_raises(it.context_expr) and body_calls:
                            new = _target_names([it.optional_vars]) - self.values
                            self.values |= new
                            changed |= bool(new)
                        else:
                            changed |= self._bind([it.optional_vars], it.context_expr)
                elif isinstance(s, (ast.Try, getattr(ast, "TryStar", ast.Try))):
                    if any(self.calls(x) for st in _all_statements(s.body) for x in own_expressions(st)):
                        new = {h.name for h in s.handlers if h.name} - self.values
                        self.values |= new
                        changed |= bool(new)
                elif isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)) and s.name not in self.callables:
                    body = reachable(s.body)
                    if any(self.produced(x) or _uses(x, self.callables) for st in body for x in own_expressions(st)
                           if isinstance(x, ast.expr)):
                        self.callables.add(s.name)
                        changed = True
                elif isinstance(s, (ast.Import, ast.ImportFrom)):
                    new = _bound_by_production_import(s, self.rel, self.root, self.memo) - self.callables
                    self.callables |= new
                    changed |= bool(new)
                for n in own_expressions(s):
                    if isinstance(n, ast.NamedExpr):
                        changed |= self._bind([n.target], n.value)
                    if not isinstance(n, ast.Call):
                        continue
                    args = list(n.args) + [k.value for k in n.keywords]
                    if self.call(n):
                        # an argument handed to production: production may write through it
                        new = {x.id for a in args for x in ast.walk(a) if isinstance(x, ast.Name)} - self.values
                        self.values |= new
                        changed |= bool(new)
                    elif isinstance(n.func, ast.Attribute) and any(self.produced(a) for a in args):
                        # out.append(<produced>): a LOCAL container (not a module: json.dumps(<produced>))
                        new = (_target_names([n.func.value]) & self.locals) - self.values
                        self.values |= new
                        changed |= bool(new)
                    if isinstance(n.func, ast.Name) and n.func.id in defs and any(self.produced(a) for a in args):
                        d = defs[n.func.id].args
                        new = {x.arg for x in d.posonlyargs + d.args + d.kwonlyargs} - self.values
                        self.values |= new
                        changed |= bool(new)


def _same(a: ast.AST, b: ast.AST) -> bool:
    return ast.dump(a) == ast.dump(b)


def _tautology(e: ast.AST) -> str | None:
    """Why a condition is constant or tautological, or None."""
    if const_truth(e) is not None:
        return "its condition is a constant truth value"
    if not any(isinstance(n, ast.Name) for n in ast.walk(e)):
        return "its condition names nothing (literal-only operands)"
    if isinstance(e, ast.Compare):
        ops = [e.left, *e.comparators]
        if any(_same(ops[i], ops[i + 1]) for i in range(len(ops) - 1)):
            return "it compares an expression with itself"
    if isinstance(e, ast.BoolOp) and isinstance(e.op, ast.Or):
        for v in e.values:
            why = _tautology(v)
            if why:
                return why
    return None


def non_causal_reason(s: ast.stmt, kind: str, flow: "_Flow") -> str | None:
    """Why a marked assertion statement cannot depend on production behaviour (CP26-06), or None."""
    if kind == "assert":
        why = _tautology(s.test)
        if why:
            return why
        if not flow.produced(s.test):
            return ("no data flow from a value a call into asmh/ produced in the test reaches its condition "
                    "(it neither calls asmh/ nor names a produced value)")
        return None
    # a `raise` in the body satisfies pytest.raises by itself, whatever it constructs
    if not any(flow.calls(x) for st in _all_statements(s.body) if not isinstance(st, ast.Raise)
               for x in own_expressions(st)):
        return "its pytest.raises body calls nothing in asmh/ (directly or through a helper, fixture or produced value)"
    return None


def _innermost(stmts, line: int):
    cover = [s for s in stmts if s.lineno <= line <= (s.end_lineno or s.lineno)]
    return max(cover, key=lambda s: (s.lineno, -(s.end_lineno or s.lineno)), default=None)


def assertions_of(node: str, funcs: dict, root: Path) -> tuple[dict[tuple, list[int]], list[str]]:
    """The marked assertions inside one test function: {(AT id, POSITIVE|NEGATIVE, scenario): [statement line, ..]}
    and the problems (a marker that is not on an assertion statement of this function)."""
    f = funcs.get(node.split("[", 1)[0])
    if f is None:
        return {}, [f"{node} is not a test function in the tree"]
    src = _source(root / f["file"])
    if src is None:
        return {}, [f"{f['file']} cannot be parsed"]
    tree, comments = src
    fn = _function_def(tree, f.get("qualname") or [f["function"]])
    if fn is None:
        return {}, [f"{node}: function not found in {f['file']}"]
    stmts = reachable(fn.body)
    everything = list(_all_statements(fn.body))
    hidden = {k: swallowed(fn, k) for k in _CATCHES}
    flow = None
    out: dict[tuple, list[int]] = {}
    problems = []
    for line in range(fn.lineno, fn.end_lineno + 1):
        marks = list(MARKER_RE.finditer(comments.get(line, "")))
        if not marks:
            continue
        inner = _innermost(stmts, line)
        anywhere = _innermost(everything, line)
        for m in marks:
            if anywhere is not None and anywhere is not inner and _assertion_kind(anywhere, line) is not None:
                problems.append(f"{node}: marker '{m.group(0)}' (line {line}) is on an unreachable assertion (under a "
                                "constant-false or TYPE_CHECKING condition, after return/raise/continue/break/"
                                "pytest.fail, or in a nested def or class that reachable code never calls)")
                continue
            kind = None if inner is None else _assertion_kind(inner, line)
            if kind is None:
                problems.append(f"{node}: marker '{m.group(0)}' (line {line}) is not on an assertion statement of "
                                "the function (assert / with pytest.raises header)")
                continue
            if id(inner) in hidden[kind]:
                problems.append(f"{node}: marker '{m.group(0)}' (line {line}) is on an assertion whose failure is "
                                f"swallowed (inside {hidden[kind][id(inner)]}): running it proves nothing")
                continue
            if flow is None:
                flow = _Flow(fn, f, root)
            why = non_causal_reason(inner, kind, flow)
            if why:
                problems.append(f"{node}: marker '{m.group(0)}' (line {line}) is on an assertion that cannot depend "
                                f"on production behaviour: {why} (CP26-06)")
                continue
            out.setdefault((m.group(1), m.group(2), m.group(3)), []).append(inner.lineno)
    return out, problems


def evidence_entries(a: dict, pol: str) -> list:
    v = a.get(pol)
    return v if isinstance(v, list) else []


def evidence_errors(a: dict, funcs: dict, root: Path) -> list[str]:
    """Static checks of the positive/negative evidence of one AT entry (CP24-01). Entries with scenario null are
    claimed cases whose assertion is not identified yet: allowed in the map, never enough to validate."""
    e: list[str] = []
    ids = {n.get("id") for n in a.get("nodes") or [] if isinstance(n, dict)}
    used: dict[tuple, list[str]] = {}
    for pol, word in POLARITY.items():
        if not isinstance(a.get(pol, []), list):
            e.append(f"{pol} is not a list")
            continue
        for x in evidence_entries(a, pol):
            if not isinstance(x, dict):
                e.append(f"{pol} case {str(x)[:80]} is a bare node id: name the test node, the scenario of its "
                         "marked assertion and the case ({node, scenario, case}); a node id names no assertion")
                continue
            node, sc, case = x.get("node"), x.get("scenario"), x.get("case")
            if set(x) - {"node", "scenario", "case"}:
                e.append(f"{pol} case {node}: unknown fields {sorted(set(x) - {'node', 'scenario', 'case'})}")
            if not isinstance(node, str) or node not in ids:
                e.append(f"{pol} case {node} is not one of the mapped nodes")
                continue
            if "[" in node:
                e.append(f"{pol} case {node}: name a parametrised case in `case`, not in the node id")
            if case is not None and (not isinstance(case, str) or not case or "[" in case or "]" in case):
                e.append(f"{pol} case {node}: malformed case id {case!r}")
            if sc is None:
                continue
            if not isinstance(sc, str) or not SCENARIO_RE.fullmatch(sc):
                e.append(f"{pol} case {node}: malformed scenario {sc!r}")
                continue
            if funcs.get(node, {}).get("parametrized") and case is None:
                e.append(f"{pol} case {node} is parametrised: name the exact case id that proves {sc}")
            marks, probs = assertions_of(node, funcs, root)
            e.extend(p for p in probs if p not in e)
            lines = marks.get((a.get("id"), word, sc), [])
            if not lines:
                e.append(f"{pol} case {node}: no assertion marked '# {a.get('id')}: {word} {sc}' in the function")
                continue
            if len(lines) > 1:
                e.append(f"{pol} case {node}: marker {word} {sc} is on {len(lines)} assertions (ambiguous)")
                continue
            key = (funcs[node]["file"], lines[0])
            other = next((u for u in used.get(key, []) if not u.startswith(pol + " ")), None)
            if other:
                e.append(f"{pol} case {node} {sc} names the same assertion ({key[0]}:{lines[0]}) as the {other} "
                         "case: positive and negative need separately identified assertions")
            used.setdefault(key, []).append(f"{pol} {sc}")
    return e


# ------------------------------------------------------------------------------------------------ level evidence
def _module_path(root: Path, mod: str | None) -> str | None:
    """Repository path of an in-tree test helper module (tests.* / acceptance.*); None for anything else."""
    if not mod or mod.split(".", 1)[0] not in TEST_ROOTS:
        return None
    rel = mod.replace(".", "/")
    for cand in (rel + ".py", rel + "/__init__.py"):
        if (root / cand).is_file():
            return cand
    return None


def _refs(stmts) -> set[str]:
    """Names (and `name.attr`) the given statements themselves evaluate (CP25-03: pass reachable statements only)."""
    out = set()
    for s in stmts:
        for n in own_expressions(s):
            if isinstance(n, ast.Name):
                out.add(n.id)
            elif isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name):
                out.add(f"{n.value.id}.{n.attr}")
    return out


def _live_code(d: ast.AST) -> list:
    """The statements of a def / class that can run: the def itself (decorators, defaults) and its reachable body; a
    module-level class with all its methods (any may be called)."""
    if isinstance(d, ast.ClassDef):
        return [d] + reachable(d.body, ANY_CALLED)
    return [d] + reachable(d.body)


def _bound_by_import(imp: ast.AST, rel: str, roots: set[tuple[str, str]], root: Path, memo: dict) -> set[str]:
    """Names an import statement binds to a composition-root symbol, or to a composing name of a test helper module.
    A module bound under a name (`import pkg.mod as X`, `from pkg import mod`) binds `X.<name>` for each of them."""
    out = set()

    def module_alias(mod: str, alias: str) -> None:
        for rmod, sym in roots:
            if mod == rmod:
                out.add(f"{alias}.{sym}")
        helper = _module_path(root, mod)
        if helper and helper != rel:
            out.update(f"{alias}.{n}" for n in composing_names(helper, roots, root, memo) if "." not in n)

    if isinstance(imp, ast.ImportFrom) and imp.level == 0 and imp.module:
        for al in imp.names:
            if (imp.module, al.name) in roots:
                out.add(al.asname or al.name)
                continue
            helper = _module_path(root, imp.module)
            if helper and helper != rel and al.name in composing_names(helper, roots, root, memo):
                out.add(al.asname or al.name)
            module_alias(f"{imp.module}.{al.name}", al.asname or al.name)
    elif isinstance(imp, ast.Import):
        for al in imp.names:
            if al.asname:
                module_alias(al.name, al.asname)
    return out


def composing_names(rel: str, roots: set[tuple[str, str]], root: Path, memo: dict | None = None) -> set[str]:
    """Module-level names of `rel` that reach a production composition-root symbol: names imported from the root (or
    from a test helper module where they compose it), and module-level functions/classes whose body uses one of them
    (fixpoint). Memoised; a module being computed counts as composing nothing (no cycles)."""
    memo = {} if memo is None else memo
    if rel in memo:
        return memo[rel]
    memo[rel] = set()
    src = _source(root / rel)
    if src is None:
        return set()
    tree = src[0]
    names: set[str] = set()
    top = list(_statements(tree.body))              # reachable module code (not under TYPE_CHECKING / if False)
    for s in top:
        if isinstance(s, (ast.Import, ast.ImportFrom)):
            names |= _bound_by_import(s, rel, roots, root, memo)
    defs = [s for s in top if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]
    live = {id(d): _live_code(d) for d in defs}
    changed = True
    while changed:
        changed = False
        for d in defs:
            if d.name in names:
                continue
            inner = set()
            for s in live[id(d)]:
                if isinstance(s, (ast.Import, ast.ImportFrom)):
                    inner |= _bound_by_import(s, rel, roots, root, memo)
            if inner or _refs(live[id(d)]) & names:
                names.add(d.name)
                changed = True
    memo[rel] = names
    return names


def _conftests(rel: str, root: Path) -> list[str]:
    parts = rel.split("/")[:-1]
    out = []
    for k in range(len(parts), 0, -1):
        c = "/".join(parts[:k]) + "/conftest.py"
        if (root / c).is_file():
            out.append(c)
    return out


def parse_roots(spec) -> set[tuple[str, str]]:
    out = set()
    for x in spec or []:
        if isinstance(x, str) and x.count(":") == 1 and all(x.split(":")):
            out.add(tuple(x.split(":")))
    return out


def composes_production(node: str, funcs: dict, root: Path, composition_roots) -> tuple[bool, str]:
    """(True, how) when the test function uses a production composition-root symbol (directly, through a fixture
    it requests, or through a module-level helper or test helper module that does); (False, why) otherwise."""
    roots = parse_roots(composition_roots)
    if not roots:
        return False, "the map lists no production composition root"
    f = funcs.get(node.split("[", 1)[0])
    if f is None:
        return False, "not a test function"
    src = _source(root / f["file"])
    fn = _function_def(src[0], f.get("qualname") or [f["function"]]) if src else None
    if fn is None:
        return False, "function not found"
    memo: dict = {}
    names = composing_names(f["file"], roots, root, memo)
    code = _live_code(fn)                          # CP25-03: reachable statements only
    for s in code:
        if isinstance(s, (ast.Import, ast.ImportFrom)) and _bound_by_import(s, f["file"], roots, root, memo):
            return True, "imports the composition root in its body"
    hit = _refs(code) & names
    if hit:
        return True, f"uses {sorted(hit)[0]}"
    fixtures = set(names)
    for c in _conftests(f["file"], root):
        fixtures |= composing_names(c, roots, root, memo)
    hit = set(f.get("params") or []) & fixtures
    if hit:
        return True, f"requests the composing fixture {sorted(hit)[0]}"
    return False, ("neither the function, a fixture it requests nor a helper it calls uses a production composition "
                   f"root ({', '.join(sorted(':'.join(r) for r in roots))})")


def effective_level(node: str, claimed: str, funcs: dict, root: Path, composition_roots, kvm_passed: bool) \
        -> tuple[str, str | None]:
    """The level a node's evidence actually supports, and why it is lower than claimed (None when not lower).
    COMPOSED needs composes_production; REAL needs that AND a passing record of the node from a KVM workflow run
    (source KVM: tools/requirement_execution.py ingest-kvm, CP25-06). A KVM cell `kvm:<workflow>:<cell>` is the
    workflow's own microVM run: REAL exactly when an ingested KVM record shows it passed, and nothing without one."""
    if str(node).startswith("kvm:"):
        if claimed == "REAL" and kvm_passed and _re().kvm_node(node):
            return "REAL", None
        return "COMPONENT", "a KVM cell provides REAL only through a passing ingested KVM record of the candidate"
    if claimed not in LEVELS or claimed == "COMPONENT":
        return ("COMPONENT" if claimed in LEVELS else claimed), None
    ok, why = composes_production(node, funcs, root, composition_roots)
    if not ok:
        return "COMPONENT", f"claimed {claimed}, capped at COMPONENT: {why}"
    if claimed == "REAL" and not kvm_passed:
        return "COMPOSED", "claimed REAL, capped at COMPOSED: no passing record of a KVM workflow run of the node"
    return claimed, None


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
    print(json.dumps({"global": glob, "rows_with_errors": bad, "evidence_limits": EVIDENCE_LIMITS}, indent=1))
    return 1 if glob or bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
