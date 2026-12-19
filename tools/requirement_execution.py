#!/usr/bin/env python3
"""Execution results of mapped acceptance-test nodes, bound to the exact candidate commit and tree (CP23-01).

A node counts as EXECUTED only when a JUnit report that
  * lies in the evidence directory (candidates/integration/phase1-execution/, a regular file, no symlink),
  * still has the SHA-256 digest recorded for it in candidates/integration/phase1-requirement-execution.json,
  * carries the provenance tools/run_tests.py embeds (testsuite properties asmh.commit, asmh.tree, asmh.dirty=false),
    consistent with the record and with git (the tree is the commit's tree),
  * was produced on the candidate: the same commit, or an ancestor that differs from it only in the checklist's own
    output files (OUTPUT_PATHS), with no uncommitted change outside those files,
shows that node passed (every parametrised instance passed, at least one ran). The per-node outcomes of a record are
re-derived from the JUnit report: a record whose outcomes differ from its JUnit is fabricated and counts for nothing.

What this trusts, and who can write it: a LOCAL record is builder evidence (the builder runs the tests and can write
both the report and the record); a CI record names the GitHub Actions run whose uploaded artifact
(test-results-<shard>) it was downloaded from, and the run's head commit is checked by whoever re-downloads it.
Neither is independent acceptance.

  python tools/requirement_execution.py run    [--map ...] [--files-per-batch 8]   # local run of the mapped nodes
  python tools/requirement_execution.py ingest JUNIT [--source CI --ci-run URL]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE_DIR = "candidates/integration/phase1-execution"
RECORD = "candidates/integration/phase1-requirement-execution.json"
FORMAT = "asmh-requirement-execution/1"
OUTPUT_PATHS = ("candidates/integration/phase1-requirement-checklist.json",
                "candidates/integration/phase1-requirement-checklist.md", RECORD, EVIDENCE_DIR + "/")
PROPS = ("asmh.commit", "asmh.tree", "asmh.dirty")


def git(root: Path, *args: str) -> str | None:
    r = subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True)
    return r.stdout.rstrip() if r.returncode == 0 else None     # rstrip: porcelain lines start with a space


def is_output(path: str) -> bool:
    return any(path == p or (p.endswith("/") and path.startswith(p)) for p in OUTPUT_PATHS)


def dirty_paths(root: Path) -> list[str]:
    out = git(root, "status", "--porcelain", "--untracked-files=all")
    if out is None:
        return ["<not a git work tree>"]
    return [ln[3:].split(" -> ")[-1].strip('"') for ln in out.splitlines() if ln.strip()]


def provenance(root: Path = ROOT) -> dict[str, str]:
    """The commit and tree a test run is about to execute, and whether the work tree differs from them (any change
    outside the checklist outputs and the evidence directory makes the run's tree unknown)."""
    commit = git(root, "rev-parse", "HEAD") or ""
    tree = git(root, "rev-parse", "HEAD^{tree}") or ""
    dirty = [p for p in dirty_paths(root) if not is_output(p)]     # the evidence and checklist outputs are not code
    out = {"asmh.commit": commit, "asmh.tree": tree, "asmh.dirty": "true" if dirty or not commit else "false"}
    for k in ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_SHA", "GITHUB_REPOSITORY", "GITHUB_WORKFLOW"):
        if os.environ.get(k):
            out["asmh." + k.lower()] = os.environ[k]
    return out


def _suites(root_el: ET.Element) -> list[ET.Element]:
    return [root_el] if root_el.tag == "testsuite" else [s for s in root_el if s.tag == "testsuite"]


def embed(junit: Path, prov: dict[str, str]) -> None:
    """Write the provenance into every testsuite of a JUnit report (properties), as tools/run_tests.py does."""
    tree = ET.parse(junit)
    for s in _suites(tree.getroot()):
        props = s.find("properties")
        if props is None:
            props = ET.Element("properties")
            s.insert(0, props)
        for p in list(props):
            if (p.get("name") or "").startswith("asmh."):
                props.remove(p)
        for k, v in prov.items():
            ET.SubElement(props, "property", name=k, value=v)
    tree.write(junit, encoding="utf-8", xml_declaration=True)


def read_embedded(junit: Path) -> dict[str, str]:
    vals: dict[str, set[str]] = {}
    for s in _suites(ET.parse(junit).getroot()):
        for p in s.iter("property"):
            if (p.get("name") or "").startswith("asmh."):
                vals.setdefault(p.get("name"), set()).add(p.get("value") or "")
    return {k: next(iter(v)) if len(v) == 1 else "<conflicting>" for k, v in vals.items()}


def _node_file(classname: str, root: Path) -> tuple[str, list[str]] | None:
    parts = classname.split(".")
    for k in range(len(parts), 0, -1):
        f = "/".join(parts[:k]) + ".py"
        if (root / f).is_file():
            return f, parts[k:]
    return None


def outcomes(junit: Path, root: Path = ROOT) -> dict[str, str]:
    """pytest node id -> passed | failed | error | skipped, from a JUnit report."""
    out: dict[str, str] = {}
    for tc in ET.parse(junit).getroot().iter("testcase"):
        loc = _node_file(tc.get("classname") or "", root)
        if loc is None:
            continue
        node = "::".join([loc[0], *loc[1], tc.get("name") or ""])
        kids = {c.tag for c in tc}
        res = ("failed" if "failure" in kids else "error" if "error" in kids else
               "skipped" if "skipped" in kids else "passed")
        if out.get(node, "passed") != "passed":
            continue
        out[node] = res
    return out


def sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _evidence_file(junit: Path, root: Path) -> str:
    ev = (root / EVIDENCE_DIR).resolve()
    if junit.is_symlink() or not junit.resolve().is_relative_to(ev) or not junit.is_file():
        raise ValueError(f"{junit} is not a regular file in the evidence directory {EVIDENCE_DIR}")
    return junit.resolve().relative_to(root.resolve()).as_posix()


def ingest(junit: Path, root: Path = ROOT, record_path: Path | None = None, source: str = "LOCAL",
           ci_run: str | None = None) -> dict:
    """Record a JUnit report: its digest, its embedded provenance and its per-node outcomes."""
    rel = _evidence_file(Path(junit), root)
    prov = read_embedded(Path(junit))
    if any(not prov.get(k) or prov[k] == "<conflicting>" for k in PROPS):
        raise ValueError(f"{rel} carries no complete provenance ({', '.join(PROPS)}); not recordable")
    if source not in ("LOCAL", "CI") or (source == "CI") != bool(ci_run):
        raise ValueError("source is LOCAL, or CI with the run URL it was downloaded from")
    rec = {"junit": rel, "sha256": sha256(Path(junit)), "source": source, "ci_run": ci_run,
           "commit": prov["asmh.commit"], "tree": prov["asmh.tree"], "dirty": prov["asmh.dirty"] == "true",
           "github": {k[5:]: v for k, v in prov.items() if k.startswith("asmh.github_")},
           "nodes": dict(sorted(outcomes(Path(junit), root).items()))}
    record_path = record_path or root / RECORD
    d = json.loads(record_path.read_text(encoding="utf-8")) if record_path.is_file() else {"format": FORMAT, "records": []}
    d["records"] = [r for r in d.get("records") or [] if r.get("junit") != rel] + [rec]
    record_path.parent.mkdir(parents=True, exist_ok=True)
    record_path.write_text(json.dumps(d, indent=1) + "\n", encoding="utf-8")
    return rec


def candidate_equivalent(commit: str, candidate: str, root: Path) -> str | None:
    """None when evidence produced at `commit` describes the candidate's code, else why not."""
    if commit == candidate:
        return None
    if git(root, "merge-base", "--is-ancestor", commit, candidate) is None:
        return f"stale: commit {commit[:12]} is not the candidate {candidate[:12]} nor its ancestor"
    changed = (git(root, "diff", "--name-only", commit, candidate) or "").splitlines()
    other = [p for p in changed if not is_output(p)]
    if other:
        return (f"stale: commit {commit[:12]} differs from the candidate {candidate[:12]} in {len(other)} file(s) "
                f"outside the checklist outputs (e.g. {other[0]})")
    return None


def verify(root: Path = ROOT, record_path: Path | None = None) -> tuple[dict[str, list[dict]], list[str], str]:
    """(node id -> the valid records that show it passed (per parametrised instance too), problems, candidate)."""
    record_path = record_path or root / RECORD
    candidate = git(root, "rev-parse", "HEAD") or ""
    problems: list[str] = []
    passed: dict[str, list[dict]] = {}
    if not record_path.is_file():
        return passed, ["no execution record (no mapped node is executed)"], candidate
    try:
        d = json.loads(record_path.read_text(encoding="utf-8"))
    except ValueError:
        return passed, ["execution record is not JSON"], candidate
    if d.get("format") != FORMAT:
        return passed, [f"execution record format is not {FORMAT}"], candidate
    dirty = [p for p in dirty_paths(root) if not is_output(p)]
    if dirty:
        return passed, [f"stale: the work tree has uncommitted changes outside the checklist outputs "
                        f"({len(dirty)} file(s), e.g. {dirty[0]}); no record describes it"], candidate
    for rec in d.get("records") or []:
        why = _check_record(rec, root, candidate)
        if why:
            problems.append(f"{rec.get('junit')}: {why}")
            continue
        ref = {"junit": rec["junit"], "junit_sha256": rec["sha256"], "commit": rec["commit"], "tree": rec["tree"],
               "source": rec["source"], "ci_run": rec.get("ci_run")}
        for node, res in rec["nodes"].items():
            passed.setdefault(node, []).append({**ref, "outcome": res})
    return passed, problems, candidate


def _check_record(rec: dict, root: Path, candidate: str) -> str | None:
    try:
        p = root / rec["junit"]
        _evidence_file(p, root)
    except (KeyError, TypeError, ValueError) as ex:
        return f"junit absent or outside the evidence directory ({ex})"
    if sha256(p) != rec.get("sha256"):
        return "junit digest differs from the recorded digest (altered or replaced report)"
    try:
        prov = read_embedded(p)
    except ET.ParseError:
        return "junit is not a JUnit report"
    if any(not prov.get(k) for k in PROPS):
        return "junit carries no provenance"
    if prov["asmh.commit"] != rec.get("commit") or prov["asmh.tree"] != rec.get("tree"):
        return "recorded commit/tree differ from the junit's embedded provenance"
    if prov["asmh.dirty"] != "false" or rec.get("dirty"):
        return "the run was made on a work tree with uncommitted changes"
    if git(root, "rev-parse", f"{rec['commit']}^{{tree}}") != rec["tree"]:
        return "the recorded tree is not the tree of the recorded commit"
    if rec.get("source") not in ("LOCAL", "CI") or (rec.get("source") == "CI") != bool(rec.get("ci_run")):
        return "source is neither LOCAL nor CI with its run URL"
    if outcomes(p, root) != rec.get("nodes"):
        return "recorded node outcomes do not match its junit (fabricated record)"
    return candidate_equivalent(rec["commit"], candidate, root)


def node_result(node: str, passed: dict[str, list[dict]]) -> tuple[bool, list[dict]]:
    """Did every recorded run of the node (and of each of its parametrised instances) pass, and did at least one run?
    A failure in any valid record of the candidate outweighs a pass in another."""
    recs = [r for k, v in passed.items() if k == node or k.startswith(node + "[") for r in v]
    return (bool(recs) and all(r["outcome"] == "passed" for r in recs)), recs


# --------------------------------------------------------------------------------------------- local run
def run_local(nodes: list[str], root: Path = ROOT, batch: int = 8, python: str = sys.executable,
              basetemp: str | None = None) -> list[dict]:
    """Run the mapped nodes on the committed, clean candidate; one JUnit report per batch of test files."""
    prov = provenance(root)
    if prov["asmh.dirty"] != "false":
        raise SystemExit("refusing: the work tree is not clean, so no run could be bound to a commit")
    by_file: dict[str, list[str]] = {}
    for n in nodes:
        by_file.setdefault(n.split("::", 1)[0], []).append(n)
    files = sorted(by_file)
    recs = []
    (root / EVIDENCE_DIR).mkdir(parents=True, exist_ok=True)
    for i in range(0, len(files), batch):
        group = files[i:i + batch]
        junit = root / EVIDENCE_DIR / f"junit-local-{prov['asmh.commit'][:12]}-{i // batch:03d}.xml"
        args = [python, "-m", "pytest", "-q", "-p", "no:cacheprovider", f"--junitxml={junit}"]
        if basetemp:
            args.append(f"--basetemp={basetemp}/{i // batch:03d}")
        sel = [n for f in group for n in by_file[f]]
        print(f"batch {i // batch}: {len(group)} files, {len(sel)} nodes", flush=True)
        before = provenance(root)                  # a batch after a test dirtied the tree is recorded as dirty
        subprocess.run(args + sel, cwd=root)
        if not junit.is_file():
            print(f"batch {i // batch}: no junit written", flush=True)
            continue
        if before["asmh.commit"] != prov["asmh.commit"]:
            raise SystemExit("refusing: HEAD moved during the run")
        embed(junit, before)
        recs.append(ingest(junit, root))
    return recs


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--map", type=Path, default=None)
    r.add_argument("--files-per-batch", type=int, default=8)
    r.add_argument("--only", nargs="*", default=None, help="restrict to these test files")
    r.add_argument("--basetemp", default=None)
    g = sub.add_parser("ingest")
    g.add_argument("junit", type=Path)
    g.add_argument("--source", default="LOCAL", choices=("LOCAL", "CI"))
    g.add_argument("--ci-run", default=None)
    a = ap.parse_args(argv)
    if a.cmd == "ingest":
        print(json.dumps({k: v for k, v in ingest(a.junit, ROOT, source=a.source, ci_run=a.ci_run).items()
                          if k != "nodes"}, indent=1))
        return 0
    sys.path.insert(0, str(ROOT / "tools"))
    import requirement_map as M
    m = M.load(a.map or M.MAP)
    funcs = M.test_functions(ROOT)
    nodes = sorted({n["id"] for row in m["rows"] for at in row["acceptance_tests"] for n in at["nodes"]
                    if funcs.get(n["id"].split("[", 1)[0], {}).get("collected")})
    if a.only:
        nodes = [n for n in nodes if n.split("::", 1)[0] in a.only]
    recs = run_local(nodes, ROOT, a.files_per_batch, basetemp=a.basetemp)
    print(json.dumps([{k: v for k, v in x.items() if k != "nodes"} for x in recs], indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
