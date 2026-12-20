#!/usr/bin/env python3
"""Execution results of mapped acceptance-test nodes, bound to the exact candidate commit and tree (CP23-01), and the
source that produced them (CP24: LOCAL builder runs never validate a requirement).

A node counts as executed only when a JUnit report that
  * lies in the evidence directory (candidates/integration/phase1-execution/, a regular file, no symlink),
  * still has the SHA-256 digest recorded for it in candidates/integration/phase1-requirement-execution.json,
  * carries the provenance tools/run_tests.py embeds (testsuite properties asmh.commit, asmh.tree, asmh.dirty=false),
    consistent with the record and with git (the tree is the commit's tree),
  * was produced on the candidate: the same commit, or an ancestor that differs from it only in the checklist's own
    output files (OUTPUT_PATHS), with no uncommitted change outside those files,
shows that node passed (every parametrised instance passed, at least one ran). The per-node outcomes of a record are
re-derived from the JUnit report: a record whose outcomes differ from its JUnit is fabricated and counts for nothing.

Sources, and what each one trusts (who can write it):
  LOCAL  `run` / `ingest JUNIT`: the builder ran the tests (or says so). The builder can write the report, its
         provenance and the record, so a LOCAL record is builder-attested only: tools/requirement_checklist.py gives
         it at most the tier EXECUTED_LOCAL and never EXECUTED or VALIDATED.
  CI     `ingest-ci RUN_ID` only (no flag labels a report CI). Through the GitHub API (`gh api`) it checks that the run
         is a finished run of pmgarg/asmh's .github/workflows/ci.yml (repository and head repository), that its
         head_sha is the candidate commit (or an outputs-only ancestor of it), that the shard job `python-shard (N)` of
         the run's attempt concluded success, and that the artifact test-results-N belongs to that run; it downloads
         the artifact zip, requires its SHA-256 to equal the artifact `digest` GitHub reports, requires exactly one
         member test-results-N.xml, and requires the report's embedded provenance to name that commit, its tree, a
         clean tree, and that run id / attempt / repository. It stores the zip (ci-<run>-<N>.zip) and the report
         (ci-<run>-<N>.xml) in the evidence directory and records run id, attempt, job, artifact id, digest and the
         report's SHA-256. GitHub (the Actions runner that uploaded the artifact, and the API that reports its digest)
         is the trust anchor; the builder can write neither.
         CP25-05: ingest-ci also records the candidate's CI ATTEMPT INVENTORY (`ci_inventories`, one per head SHA):
         every run of ci.yml for the exact head SHA as GitHub lists it (workflows/ci.yml/runs?head_sha=...; never
         what was uploaded), every attempt of each run, each attempt's shard jobs (a job a re-run lists again is
         carried_from the attempt it ran in) and, for every failed shard job, the failing nodes its GitHub job log
         names. A re-run shard is recorded from its own attempt's artifact (ci-<run>-a<attempt>-<N>). A CI record
         counts only as an execution the inventory lists as successful; every failed execution is a failed outcome of
         the nodes it names (none named: of every node of that shard), so a node that failed in any attempt and passed
         in another is FLAKY, never a pass. An incomplete history (truncated list, unfinished run, unreadable attempt or
         failed job log) is refused; runs of another repository or workflow in GitHub's answer are refused, a fork's
         pull-request run of the head is listed as excluded.
Offline (the checklist) a CI record is re-checked against its stored zip: zip SHA-256 = recorded digest, report =
the zip's member, embedded run id / repository = recorded. A builder who forges report, zip and record together is
NOT detectable offline; `verify-ci` re-reads each artifact's metadata from GitHub (id, name, digest, run, head_sha,
job conclusion; `--download` re-downloads and compares the bytes) and is what an independent reviewer runs. The
checklist labels every CI record "CI (verify with tools/requirement_execution.py verify-ci)" for that reason. The same
holds for the attempt inventory: offline only its digest and its consistency with the records are checked (a forged,
self-consistent inventory is the named residual); verify-ci re-fetches it from GitHub and names every difference (an
attempt missing from the record, an older copy, an edited one).
Pull-request runs test GitHub's merge commit, not the head commit, so their reports never match head_sha: use a push
run of the candidate.

  python tools/requirement_execution.py run    [--map ...] [--files-per-batch 8]   # LOCAL run of the mapped nodes
  python tools/requirement_execution.py ingest JUNIT                              # LOCAL report
  python tools/requirement_execution.py ingest-ci RUN_ID [--shards 0 1 2 3] [--candidate SHA]
  python tools/requirement_execution.py verify-ci [--download]
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Callable

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE_DIR = "candidates/integration/phase1-execution"
RECORD = "candidates/integration/phase1-requirement-execution.json"
FORMAT = "asmh-requirement-execution/1"
# Prose hand-off documents written after the candidate's CI run (they quote its run and the checklist counts). They
# are read by people only: no code or test opens them (tests/dev/test_cp24_requirement_ci_evidence.py checks that).
HANDOFF_DOCS = ("candidates/integration/checkpoint-2026-12-19-24.md",
                "candidates/integration/cp24-owner-ledger-request.md",
                "candidates/integration/checkpoint-2026-12-20-25.md",
                "candidates/integration/cp25-owner-ledger-request.md")
# The reviewer's signed verdicts (tools/requirement_verdict.py) are outputs too: each binds its own candidate and the
# digests of everything it judged, so adding one never changes what the code and its evidence are.
VERDICT_DIR = "candidates/integration/phase1-requirement-verdicts"
OUTPUT_PATHS = ("candidates/integration/phase1-requirement-checklist.json",
                "candidates/integration/phase1-requirement-checklist.md", RECORD, EVIDENCE_DIR + "/", VERDICT_DIR + "/",
                *HANDOFF_DOCS)
PROPS = ("asmh.commit", "asmh.tree", "asmh.dirty")
CI_REPO = "pmgarg/asmh"
CI_WORKFLOW = ".github/workflows/ci.yml"
CI_JOB = re.compile(r"python-shard \(([0-9]+)\)( \[push\])?")
CI_FIELDS = ("repository", "workflow", "run_id", "run_attempt", "head_sha", "shard", "job_id", "job_name",
             "job_conclusion", "artifact_id", "artifact_name", "artifact_digest", "zip", "xml_sha256")
CI_VERIFY_NOTE = "CI (verify with tools/requirement_execution.py verify-ci)"
MAX_ARTIFACT = 64 * 1024 * 1024
# CP25-05: the candidate's CI attempt inventory (every run of CI_WORKFLOW for the exact head SHA, every attempt, every
# shard job, the failing nodes of each failed one), as the GitHub API lists it; kept in the record under ci_inventories
INVENTORY_FORMAT = "asmh-ci-attempts/1"
INVENTORY_KEYS = ("format", "repository", "workflow", "head_sha", "runs")
# pytest's short test summary lines in a GitHub job log ("<timestamp> FAILED tests/x.py::test - reason")
FAILED_LINE = re.compile(r"^(?:\d{4}-\d\d-\d\dT[0-9:.]+Z )?(?:FAILED|ERROR) (tests/[^\s]+?)(?: - .*)?$")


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
    return _embedded(ET.parse(junit).getroot())


def _embedded(root_el: ET.Element) -> dict[str, str]:
    vals: dict[str, set[str]] = {}
    for s in _suites(root_el):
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


def _read_record(record_path: Path) -> dict:
    return json.loads(record_path.read_text(encoding="utf-8")) if record_path.is_file() else {"format": FORMAT,
                                                                                               "records": []}


def _write_record(record_path: Path, d: dict) -> None:
    record_path.parent.mkdir(parents=True, exist_ok=True)
    record_path.write_text(json.dumps(d, indent=1) + "\n", encoding="utf-8")


def _complete_provenance(junit: Path, rel: str) -> dict[str, str]:
    try:
        prov = read_embedded(junit)
    except ET.ParseError:
        raise ValueError(f"{rel} is not a JUnit report (no provenance)") from None
    if any(not prov.get(k) or prov[k] == "<conflicting>" for k in PROPS):
        raise ValueError(f"{rel} carries no complete provenance ({', '.join(PROPS)}); not recordable")
    return prov


def ingest(junit: Path, root: Path = ROOT, record_path: Path | None = None) -> dict:
    """Record a LOCAL JUnit report (builder-attested): its digest, its embedded provenance and its per-node outcomes.
    There is no way to label a report CI here: CI records come from ingest_ci only."""
    rel = _evidence_file(Path(junit), root)
    if Path(junit).name.startswith("ci-"):
        raise ValueError(f"{rel}: the ci-* names are reserved for reports downloaded by ingest-ci")
    prov = _complete_provenance(Path(junit), rel)
    rec = {"junit": rel, "sha256": sha256(Path(junit)), "source": "LOCAL", "ci_run": None,
           "commit": prov["asmh.commit"], "tree": prov["asmh.tree"], "dirty": prov["asmh.dirty"] == "true",
           "github": {k[5:]: v for k, v in prov.items() if k.startswith("asmh.github_")},
           "nodes": dict(sorted(outcomes(Path(junit), root).items()))}
    record_path = record_path or root / RECORD
    d = _read_record(record_path)
    d["records"] = [r for r in d.get("records") or [] if r.get("junit") != rel] + [rec]
    _write_record(record_path, d)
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
    inventories, inv_problems = _inventories(d, root, candidate)
    problems += inv_problems
    for rec in d.get("records") or []:
        why = _check_record(rec, root, candidate)
        if why:
            problems.append(f"{rec.get('junit')}: {why}")
            continue
        ci = rec.get("ci") or {}
        cover = _not_covered(rec, inventories) if rec["source"] == "CI" else None
        if cover:
            # CP25-05: a CI record outside the candidate's attempt inventory shows no pass; its failures still count
            problems.append(f"{rec['junit']}: {cover}")
            for node, res in rec["nodes"].items():
                if res in ("failed", "error"):
                    passed.setdefault(node, []).append({**_ref(rec, ci), "outcome": res, "uncovered": True})
            continue
        ref = _ref(rec, ci)
        for node, res in rec["nodes"].items():
            passed.setdefault(node, []).append({**ref, "outcome": res})
    _attempt_failures(inventories, d.get("records") or [], passed, root)
    return passed, problems, candidate


def _ref(rec: dict, ci: dict) -> dict:
    return {"junit": rec["junit"], "junit_sha256": rec["sha256"], "commit": rec["commit"], "tree": rec["tree"],
            "source": rec["source"], "ci_run": rec.get("ci_run"),
            "ci": {k: ci[k] for k in ("run_id", "run_attempt", "shard", "artifact_id", "artifact_digest")} if ci
            else None,
            "verification": CI_VERIFY_NOTE if rec["source"] == "CI" else "LOCAL (builder-attested)"}


# --------------------------------------------------------------------------------------------- attempt inventory
def inventory_digest(inv: dict) -> str:
    """sha256 of the inventory's canonical content (everything but the digest itself)."""
    body = json.dumps({k: inv.get(k) for k in INVENTORY_KEYS}, sort_keys=True, separators=(",", ":"))
    return "sha256:" + hashlib.sha256(body.encode()).hexdigest()


def _inventory_problem(inv) -> str | None:
    """Why a recorded inventory is malformed or not this repository's ci.yml (None: well formed). Its content is
    the builder-writable copy of GitHub's answer: consistency only; verify-ci compares it with GitHub."""
    if not isinstance(inv, dict) or inv.get("format") != INVENTORY_FORMAT:
        return f"a CI attempt inventory that is not {INVENTORY_FORMAT}"
    if inv.get("repository") != CI_REPO or inv.get("workflow") != CI_WORKFLOW:
        return (f"a CI attempt inventory of {inv.get('repository')} {inv.get('workflow')}, not {CI_REPO} "
                f"{CI_WORKFLOW}")
    if not re.fullmatch(r"[0-9a-f]{40}", str(inv.get("head_sha"))) or not isinstance(inv.get("runs"), list):
        return "a CI attempt inventory without a head SHA or a run list"
    if inv.get("digest") != inventory_digest(inv):
        return "the CI attempt inventory does not hash to its recorded digest (edited after ingest-ci)"
    for run in inv["runs"]:
        if not isinstance(run, dict) or not isinstance(run.get("run_id"), int) or not isinstance(run.get("attempts"), list):
            return "a CI attempt inventory entry without run id or attempts"
        if run.get("excluded") and run["attempts"]:
            return f"excluded run {run['run_id']} carries attempts"
        for a in run["attempts"]:
            if not isinstance(a, dict) or not isinstance(a.get("shards"), list):
                return f"run {run['run_id']}: an attempt without its shard jobs"
    return None


def _inventories(d: dict, root: Path, candidate: str) -> tuple[dict[str, dict], list[str]]:
    """head SHA -> the recorded, well-formed attempt inventory of that head; and why others were dropped."""
    out: dict[str, dict] = {}
    problems: list[str] = []
    for inv in d.get("ci_inventories") or []:
        why = _inventory_problem(inv)
        if why:
            problems.append(f"CI attempt inventory {str((inv or {}).get('head_sha'))[:12]}: {why}"
                            if isinstance(inv, dict) else f"CI attempt inventory: {why}")
            continue
        if inv["head_sha"] in out:
            problems.append(f"CI attempt inventory {inv['head_sha'][:12]}: two inventories for one head")
            out.pop(inv["head_sha"])
            continue
        out[inv["head_sha"]] = inv
    return out, problems


def _executions(inv: dict):
    """(run entry, attempt entry, shard entry) of every shard job that RAN in its attempt (carried ones excluded)."""
    for run in inv.get("runs") or []:
        if run.get("excluded"):
            continue
        for a in run.get("attempts") or []:
            for sh in a.get("shards") or []:
                if sh.get("carried_from") is None:
                    yield run, a, sh


def _not_covered(rec: dict, inventories: dict[str, dict]) -> str | None:
    ci = rec.get("ci") or {}
    inv = inventories.get(ci.get("head_sha"))
    if inv is None:
        return (f"no CI attempt inventory for head {str(ci.get('head_sha'))[:12]} (ingest-ci records the candidate's "
                "whole attempt history; without it a pass cannot be shown to be the only outcome)")
    for run, a, sh in _executions(inv):
        if (run["run_id"], a.get("attempt"), sh.get("shard"), sh.get("job_id")) == \
                (ci.get("run_id"), ci.get("run_attempt"), ci.get("shard"), ci.get("job_id")):
            if sh.get("conclusion") == "success":
                return None
            return f"the attempt inventory lists job {ci.get('job_id')} as {sh.get('conclusion')}, not success"
    return (f"not an execution listed in the attempt inventory (run {ci.get('run_id')} attempt {ci.get('run_attempt')} "
            f"shard {ci.get('shard')} job {ci.get('job_id')})")


def _attempt_failures(inventories: dict[str, dict], records: list, passed: dict[str, list[dict]], root: Path) -> None:
    """Every failed shard job of a candidate-equivalent inventory is a failed outcome of the nodes its GitHub log names
    (a file-level ERROR: every recorded node of that file). A failure naming no test is a failure of every node that
    shard index ran in the candidate's CI records (unattributed): never dropped."""
    candidate = git(root, "rev-parse", "HEAD") or ""
    for head, inv in inventories.items():
        if candidate_equivalent(head, candidate, root):
            continue
        tree = git(root, "rev-parse", f"{head}^{{tree}}") or ""
        shard_nodes: dict[int, set[str]] = {}
        for r in records:
            ci = r.get("ci") or {}
            if r.get("source") == "CI" and ci.get("head_sha") == head and isinstance(r.get("nodes"), dict):
                shard_nodes.setdefault(ci.get("shard"), set()).update(r["nodes"])
        for run, a, sh in _executions(inv):
            if sh.get("conclusion") == "success":
                continue
            named = [n for n in sh.get("failed_nodes") or [] if isinstance(n, str)]
            targets: set[str] = set()
            for n in named:
                targets |= ({n} if "::" in n else {k for k in set(passed) | shard_nodes.get(sh.get("shard"), set())
                                                     if k.startswith(n + "::")} or {n})
            if not named:
                targets = set(shard_nodes.get(sh.get("shard"), set()))
            ref = {"junit": f"{EVIDENCE_DIR}/ci-{run['run_id']}-a{a.get('attempt')}-{sh.get('shard')}.log",
                   "junit_sha256": sh.get("log_sha256") or "", "commit": head, "tree": tree, "source": "CI",
                   "ci_run": _run_url(run["run_id"], a.get("attempt")),
                   "ci": {"run_id": run["run_id"], "run_attempt": a.get("attempt"), "shard": sh.get("shard"),
                          "artifact_id": None, "artifact_digest": None},
                   "verification": CI_VERIFY_NOTE, "outcome": "failed",
                   "attempt_failure": {"run_id": run["run_id"], "attempt": a.get("attempt"), "shard": sh.get("shard"),
                                       "job_id": sh.get("job_id"), "conclusion": sh.get("conclusion"),
                                       "failed_nodes": named, "unattributed": not named}}
            for t in sorted(targets):
                passed.setdefault(t, []).append(dict(ref))


def failing_nodes(log: bytes) -> list[str]:
    """The test nodes a pytest run in a GitHub job log reports FAILED or ERROR (its short test summary)."""
    out = set()
    for line in log.decode("utf-8", "replace").splitlines():
        m = FAILED_LINE.match(line.strip())
        if m:
            out.add(m.group(1))
    return sorted(out)


def attempt_inventory(head: str, fetch: Callable[[str], bytes]) -> dict:
    """The candidate's CI attempt history as GitHub lists it (CP25-05): every run of CI_REPO's CI_WORKFLOW for the
    exact head SHA (the workflow's runs filtered by head_sha, never what was uploaded), every attempt 1..run_attempt
    of each, each attempt's python-shard jobs (a job of an earlier attempt listed again by a re-run, same name and
    timestamps, is `carried_from` that attempt), and for every failed shard job that ran, the failing nodes its GitHub
    job log names. Refused (CIRefused) when the answer is incomplete (a truncated listing, an unfinished run, an
    attempt or a failed job's log that cannot be read) or not this repository's workflow. A run of another head
    repository or event (a fork's pull request: GitHub's merge commit) is listed as excluded, never as evidence."""
    listing = _json(fetch, f"repos/{CI_REPO}/actions/workflows/{Path(CI_WORKFLOW).name}/runs?head_sha={head}"
                           "&per_page=100")
    runs = listing.get("workflow_runs")
    if not isinstance(runs, list) or listing.get("total_count") != len(runs):
        raise CIRefused(f"head {head[:12]}: GitHub's run list is incomplete (total_count {listing.get('total_count')}, "
                        f"listed {len(runs) if isinstance(runs, list) else None})")
    out = []
    for run in sorted(runs, key=lambda r: r.get("id") if isinstance(r, dict) and isinstance(r.get("id"), int) else -1):
        rid = run.get("id") if isinstance(run, dict) else None
        if not isinstance(rid, int):
            raise CIRefused(f"head {head[:12]}: a listed run without an id")
        if (run.get("repository") or {}).get("full_name") != CI_REPO:
            raise CIRefused(f"head {head[:12]}: listed run {rid} is of repository "
                            f"{(run.get('repository') or {}).get('full_name')}, not {CI_REPO}")
        if run.get("path") != CI_WORKFLOW:
            raise CIRefused(f"head {head[:12]}: listed run {rid} is of workflow {run.get('path')}, not {CI_WORKFLOW}")
        if run.get("head_sha") != head:
            raise CIRefused(f"head {head[:12]}: listed run {rid} is of head {str(run.get('head_sha'))[:12]}")
        head_repo = (run.get("head_repository") or {}).get("full_name")
        if head_repo != CI_REPO or run.get("event") != "push":
            out.append({"run_id": rid, "event": run.get("event"), "head_repository": head_repo,
                        "run_attempt": run.get("run_attempt"), "conclusion": run.get("conclusion"),
                        "excluded": f"{run.get('event')} run of {head_repo}: it does not test the head commit of "
                                    f"{CI_REPO} (not evidence either way)", "attempts": []})
            continue
        _check_run(run, rid)
        attempts, ran = [], {}
        for n in range(1, int(run["run_attempt"]) + 1):
            ar = _json(fetch, f"repos/{CI_REPO}/actions/runs/{rid}/attempts/{n}")
            if ar.get("id") != rid or ar.get("run_attempt") != n or ar.get("head_sha") != head \
                    or ar.get("status") != "completed":
                raise CIRefused(f"run {rid} attempt {n}: GitHub returned no finished attempt {n} of the run at "
                                f"{head[:12]}")
            listing_j = _json(fetch, f"repos/{CI_REPO}/actions/runs/{rid}/attempts/{n}/jobs?per_page=100")
            jobs = listing_j.get("jobs")
            if not isinstance(jobs, list) or not jobs or ("total_count" in listing_j
                                                         and listing_j["total_count"] != len(jobs)):
                raise CIRefused(f"run {rid} attempt {n}: its job list is missing or incomplete (a missing attempt)")
            shards: dict[int, dict] = {}
            for j in jobs:
                m = CI_JOB.fullmatch(str(j.get("name")))
                if not m:
                    continue
                k = int(m.group(1))
                if k in shards:
                    raise CIRefused(f"run {rid} attempt {n}: two python-shard ({k}) jobs")
                if j.get("run_id") != rid or j.get("head_sha") != head:
                    raise CIRefused(f"run {rid} attempt {n}: job {j.get('id')} is not a job of the run at {head[:12]}")
                key = (j.get("name"), j.get("started_at"), j.get("completed_at"), j.get("conclusion"))
                carried = ran.get(key)
                entry = {"shard": k, "job_id": j.get("id"), "job_name": j.get("name"), "conclusion": j.get("conclusion"),
                         "started_at": j.get("started_at"), "completed_at": j.get("completed_at"),
                         "carried_from": carried, "failed_nodes": None, "log_sha256": None}
                if carried is None and j.get("conclusion") != "success":
                    try:
                        log = fetch(f"repos/{CI_REPO}/actions/jobs/{j.get('id')}/logs")
                    except Exception as ex:   # noqa: BLE001 - an unreadable failure is a missing attempt record
                        raise CIRefused(f"run {rid} attempt {n}: the log of failed job {j.get('id')} cannot be read "
                                        f"({str(ex)[:200]}): its failing tests would be unknown") from None
                    entry.update(failed_nodes=failing_nodes(log), log_sha256=hashlib.sha256(log).hexdigest())
                shards[k] = entry
            for e in shards.values():
                if e["carried_from"] is None:
                    ran.setdefault((e["job_name"], e["started_at"], e["completed_at"], e["conclusion"]), n)
            attempts.append({"attempt": n, "conclusion": ar.get("conclusion"),
                             "shards": [shards[k] for k in sorted(shards)]})
        out.append({"run_id": rid, "event": "push", "head_repository": head_repo, "run_attempt": run["run_attempt"],
                    "conclusion": run.get("conclusion"), "excluded": None, "attempts": attempts})
    inv = {"format": INVENTORY_FORMAT, "repository": CI_REPO, "workflow": CI_WORKFLOW, "head_sha": head, "runs": out}
    inv["digest"] = inventory_digest(inv)
    return inv


def flaky_nodes(passed: dict[str, list[dict]]) -> dict[str, dict]:
    """node -> {failed: [attempt failures / failing records], passed: [passing CI records]} for every node that both
    failed and passed in the candidate's CI history (FLAKY)."""
    out = {}
    for node, recs in passed.items():
        bad = [r for r in recs if r.get("source") == "CI" and r.get("outcome") in ("failed", "error")]
        good = [r for r in recs if r.get("source") == "CI" and r.get("outcome") == "passed"]
        if bad and good:
            out[node] = {"failed": bad, "passed": good}
    return out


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
    if rec.get("source") == "CI":
        why = _check_ci_offline(rec, root, p)
        if why:
            return why
    elif rec.get("source") != "LOCAL" or rec.get("ci_run") or rec.get("ci") or p.name.startswith("ci-"):
        return "source is neither LOCAL (builder-attested) nor CI with its GitHub artifact binding"
    if outcomes(p, root) != rec.get("nodes"):
        return "recorded node outcomes do not match its junit (fabricated record)"
    return candidate_equivalent(rec["commit"], candidate, root)


def node_result(node: str, passed: dict[str, list[dict]], source: str | None = None) -> tuple[bool, list[dict]]:
    """Did every recorded run of the node (and of each of its parametrised instances) pass, and did at least one run?
    A failure in any valid record of the candidate outweighs a pass in another. With `source`, only records of that
    source (LOCAL or CI) are counted as runs; a failure of any source still outweighs."""
    recs = [r for k, v in passed.items() if k == node or k.startswith(node + "[") for r in v]
    ok = bool(recs) and all(r["outcome"] == "passed" for r in recs)
    if source is not None:
        ok = ok and any(r["source"] == source for r in recs)
    return ok, recs


# --------------------------------------------------------------------------------------------- CI evidence (GitHub)
class CIRefused(ValueError):
    """A CI run, shard or record that is not evidence of the candidate."""


def gh_api(path: str) -> bytes:
    """GET a GitHub REST path with the gh CLI (its own authentication); the production fetch of ingest-ci/verify-ci."""
    r = subprocess.run(["gh", "api", path], capture_output=True)
    if r.returncode != 0:
        err = r.stderr.decode("utf-8", "replace") if isinstance(r.stderr, bytes) else str(r.stderr)
        raise CIRefused(f"gh api {path} failed: {err.strip()[:300]}")
    return r.stdout


def _json(fetch: Callable[[str], bytes], path: str) -> dict:
    try:
        d = json.loads(fetch(path))
    except CIRefused:
        raise
    except Exception as ex:   # noqa: BLE001 - any failure to read GitHub is a refusal, never evidence
        raise CIRefused(f"GitHub API {path}: {ex}") from None
    if not isinstance(d, dict):
        raise CIRefused(f"GitHub API {path}: not a JSON object")
    return d


def _run_url(run_id: int, attempt: int) -> str:
    return f"https://github.com/{CI_REPO}/actions/runs/{run_id}/attempts/{attempt}"


def _ci_paths(run_id: int, shard: int, attempt: int = 1) -> tuple[str, str]:
    """Where a shard report is stored: ci-<run>-<shard> for attempt 1 (unchanged), ci-<run>-a<attempt>-<shard> for a
    later attempt of the same run (CP25-05: a re-run shard has its own report)."""
    stem = f"ci-{run_id}-{shard}" if attempt in (1, None) else f"ci-{run_id}-a{attempt}-{shard}"
    return f"{EVIDENCE_DIR}/{stem}.xml", f"{EVIDENCE_DIR}/{stem}.zip"


def _check_run(run: dict, run_id: int) -> None:
    if run.get("id") != run_id:
        raise CIRefused(f"run {run_id}: GitHub returned run {run.get('id')}")
    for k in ("repository", "head_repository"):
        name = (run.get(k) or {}).get("full_name")
        if name != CI_REPO:
            raise CIRefused(f"run {run_id}: {k.replace('_', ' ')} {name} is not the repository {CI_REPO}")
    if run.get("path") != CI_WORKFLOW:
        raise CIRefused(f"run {run_id}: workflow {run.get('path')} is not {CI_WORKFLOW}")
    if run.get("status") != "completed":
        raise CIRefused(f"run {run_id}: not finished (status {run.get('status')})")
    if not isinstance(run.get("run_attempt"), int) or not re.fullmatch(r"[0-9a-f]{40}", str(run.get("head_sha"))):
        raise CIRefused(f"run {run_id}: no run attempt or head_sha")


def _zip_member(z: bytes, shard: int) -> bytes:
    want = f"test-results-{shard}.xml"
    try:
        with zipfile.ZipFile(io.BytesIO(z)) as zf:
            infos = zf.infolist()
            if [i.filename for i in infos] != [want]:
                raise CIRefused(f"artifact zip members {[i.filename for i in infos][:5]} are not exactly [{want}]")
            if infos[0].file_size > MAX_ARTIFACT:
                raise CIRefused(f"artifact member {want} is larger than {MAX_ARTIFACT} bytes")
            return zf.read(infos[0])
    except (zipfile.BadZipFile, OSError, EOFError) as ex:
        raise CIRefused(f"artifact zip unreadable ({ex})") from None


def _check_embedded(prov: dict, ci: dict, tree_of_commit: str | None) -> str | None:
    if any(not prov.get(k) or prov[k] == "<conflicting>" for k in PROPS):
        return f"the report carries no complete provenance ({', '.join(PROPS)})"
    if prov["asmh.dirty"] != "false":
        return "the report was made on a work tree with uncommitted changes"
    if prov["asmh.commit"] != ci["head_sha"]:
        return f"the report's embedded commit {prov['asmh.commit'][:12]} is not the run's head_sha {ci['head_sha'][:12]}"
    if not tree_of_commit or prov["asmh.tree"] != tree_of_commit:
        return "the report's embedded tree is not the tree of the run's head commit (or the commit is not local)"
    want = {"asmh.github_run_id": str(ci["run_id"]), "asmh.github_run_attempt": str(ci["run_attempt"]),
            "asmh.github_repository": CI_REPO, "asmh.github_sha": ci["head_sha"]}
    bad = [f"{k}={prov.get(k)!r} (want {v!r})" for k, v in want.items() if prov.get(k) != v]
    return f"the report's embedded GitHub values differ from the run: {', '.join(bad)}" if bad else None


def _check_ci_offline(rec: dict, root: Path, xml_path: Path) -> str | None:
    """A CI record re-checked without the network: the binding fields, the stored zip against the recorded artifact
    digest, the report against the zip, and the report's embedded run values. A consistent forgery of all of them is
    only caught by verify_ci (GitHub's digest)."""
    ci = rec.get("ci")
    if not isinstance(ci, dict) or any(ci.get(k) in (None, "") for k in CI_FIELDS):
        return "a CI record without its GitHub artifact binding (only ingest-ci writes CI records)"
    if ci["repository"] != CI_REPO or ci["workflow"] != CI_WORKFLOW:
        return f"a CI record of {ci['repository']} {ci['workflow']}, not {CI_REPO} {CI_WORKFLOW}"
    if ci["job_conclusion"] != "success" or not CI_JOB.fullmatch(str(ci["job_name"])) or \
            CI_JOB.fullmatch(str(ci["job_name"])).group(1) != str(ci["shard"]):
        return f"the shard job {ci['job_name']} concluded {ci['job_conclusion']} (only a successful shard job counts)"
    if ci["artifact_name"] != f"test-results-{ci['shard']}":
        return f"artifact {ci['artifact_name']} is not test-results-{ci['shard']}"
    xml_rel, zip_rel = _ci_paths(ci["run_id"], ci["shard"], ci["run_attempt"])
    if rec["junit"] != xml_rel or ci["zip"] != zip_rel:
        return f"a CI report is stored as {xml_rel} with {zip_rel} (found {rec['junit']}, {ci['zip']})"
    if rec.get("ci_run") != _run_url(ci["run_id"], ci["run_attempt"]):
        return "the recorded run URL is not the recorded run id and attempt"
    if ci["head_sha"] != rec.get("commit") or ci["xml_sha256"] != rec.get("sha256"):
        return "the CI binding (head_sha, report digest) differs from the record"
    zp = root / zip_rel
    try:
        _evidence_file(zp, root)
    except ValueError as ex:
        return f"the artifact zip is absent or not a regular file in the evidence directory ({ex})"
    if not str(ci["artifact_digest"]).startswith("sha256:") or sha256(zp) != ci["artifact_digest"][7:]:
        return "the stored zip does not hash to the recorded artifact digest"
    try:
        member = _zip_member(zp.read_bytes(), ci["shard"])
    except CIRefused as ex:
        return str(ex)
    if member != xml_path.read_bytes():
        return "the report is not the artifact's report (it differs from the zip member)"
    return _check_embedded(read_embedded(xml_path), ci, git(root, "rev-parse", f"{ci['head_sha']}^{{tree}}"))


def ingest_ci(run_id: int | str, root: Path = ROOT, record_path: Path | None = None,
              fetch: Callable[[str], bytes] = gh_api, candidate: str | None = None,
              shards: list[int] | None = None) -> dict:
    """Download and record the python-shard reports of one GitHub Actions run of the candidate (module docstring),
    with the candidate's whole CI attempt history (CP25-05, `attempt_inventory`): every run of the workflow for the
    head SHA and every attempt of each. Of the given run, every shard execution that succeeded is recorded from its
    own attempt's artifact (a re-run shard from the re-run, a carried shard from the attempt it ran in); failed
    executions are in the inventory with the failing nodes of their job log (a node that failed and passed is FLAKY).
    A run-level refusal (including an incomplete attempt history) raises CIRefused; a shard-level refusal (failed
    job, digest mismatch, foreign report, ...) is returned under `refused` and nothing of that shard is stored."""
    run_id = int(run_id)
    candidate = candidate or git(root, "rev-parse", "HEAD") or ""
    run = _json(fetch, f"repos/{CI_REPO}/actions/runs/{run_id}")
    _check_run(run, run_id)
    head, attempt = run["head_sha"], run["run_attempt"]
    why = candidate_equivalent(head, candidate, root) if candidate else "no candidate commit"
    if why:
        raise CIRefused(f"run {run_id}: head_sha {head[:12]} is not the candidate {candidate[:12]} ({why})")
    inv = attempt_inventory(head, fetch)
    entry = next((r for r in inv["runs"] if r["run_id"] == run_id), None)
    if entry is None:
        raise CIRefused(f"run {run_id} is not listed by GitHub among the {CI_WORKFLOW} runs of head {head[:12]}")
    if entry["excluded"]:
        raise CIRefused(f"run {run_id}: {entry['excluded']}")
    if entry["run_attempt"] != attempt:
        raise CIRefused(f"run {run_id}: GitHub lists attempt {entry['run_attempt']}, the run says {attempt}")
    arts = _json(fetch, f"repos/{CI_REPO}/actions/runs/{run_id}/artifacts?per_page=100").get("artifacts") or []
    ran: dict[int, list[tuple[int, dict]]] = {}
    for a in entry["attempts"]:
        for sh in a["shards"]:
            if sh["carried_from"] is None:
                ran.setdefault(sh["shard"], []).append((a["attempt"], sh))
    by_art: dict[int, list[dict]] = {}
    for a in arts:
        m = re.fullmatch(r"test-results-([0-9]+)", str(a.get("name")))
        if m:
            by_art.setdefault(int(m.group(1)), []).append(a)
    wanted = sorted(shards) if shards is not None else sorted(set(ran) | set(by_art))
    if not wanted:
        raise CIRefused(f"run {run_id}: no python-shard job and no test-results-N artifact")
    ci_base = {"repository": CI_REPO, "workflow": CI_WORKFLOW, "run_id": run_id, "head_sha": head}
    tree = git(root, "rev-parse", f"{head}^{{tree}}")
    recorded, refused, staged = [], [], []
    for n in wanted:
        execs = ran.get(n) or []
        ok = [(at, sh) for at, sh in execs if sh["conclusion"] == "success"]
        if not execs:
            refused.append({"shard": n, "reason": f"no python-shard ({n}) job ran in any attempt of run {run_id}"})
            continue
        if not ok:
            at, sh = execs[-1]
            refused.append({"shard": n, "reason": f"shard job {sh['job_name']} concluded {sh['conclusion']} in attempt "
                                                  f"{at} (a failed, cancelled or skipped shard is not evidence)"})
            continue
        for at, sh in ok:
            try:
                staged.append(_ingest_shard(n, at, sh, by_art.get(n) or [], len(execs), run,
                                            {**ci_base, "run_attempt": at}, tree, fetch))
            except CIRefused as ex:
                refused.append({"shard": n, "attempt": at, "reason": str(ex)})
    record_path = record_path or root / RECORD
    d = _read_record(record_path)
    for ci, z, xml in staged:
        xml_rel, zip_rel = _ci_paths(run_id, ci["shard"], ci["run_attempt"])
        for rel, data in ((zip_rel, z), (xml_rel, xml)):
            p = root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            if p.is_symlink() or p.exists():
                p.unlink()                                  # never write through a planted symlink
            p.write_bytes(data)
        prov = read_embedded(root / xml_rel)
        rec = {"junit": xml_rel, "sha256": ci["xml_sha256"], "source": "CI",
               "ci_run": _run_url(run_id, ci["run_attempt"]),
               "commit": head, "tree": prov["asmh.tree"], "dirty": False,
               "github": {k[5:]: v for k, v in prov.items() if k.startswith("asmh.github_")},
               "nodes": dict(sorted(outcomes(root / xml_rel, root).items())), "ci": {**ci, "zip": zip_rel}}
        d["records"] = [r for r in d.get("records") or [] if r.get("junit") != xml_rel] + [rec]
        recorded.append(rec)
    # the inventory is the candidate's history whatever this run contributed: recorded (replacing the head's older
    # copy) even when every shard of this run was refused, so a failed attempt is never left out
    d["ci_inventories"] = [i for i in d.get("ci_inventories") or [] if not isinstance(i, dict)
                           or i.get("head_sha") != head] + [inv]
    _write_record(record_path, d)
    return {"run_id": run_id, "run_attempt": attempt, "head_sha": head, "recorded": recorded, "refused": refused,
            "inventory": {"digest": inv["digest"], "runs": [r["run_id"] for r in inv["runs"]],
                          "failed_executions": [{"run_id": r["run_id"], "attempt": a["attempt"], "shard": sh["shard"],
                                                 "failed_nodes": sh["failed_nodes"]}
                                                for r in inv["runs"] for a in r["attempts"] for sh in a["shards"]
                                                if sh["carried_from"] is None and sh["conclusion"] != "success"]}}


def _ingest_shard(n: int, attempt: int, job: dict, arts: list[dict], executions: int, run: dict, ci_base: dict,
                  tree: str | None, fetch: Callable[[str], bytes]) -> tuple[dict, bytes, bytes]:
    """The artifact of shard n's execution in `attempt` (job = the inventory's shard entry), checked against GitHub's
    digest and the report's embedded run attempt. With one execution and one artifact, that artifact; otherwise
    (a re-run: one test-results-n per executing attempt) the one whose report names this attempt, exactly one."""
    run_id, head = ci_base["run_id"], ci_base["head_sha"]
    if not arts:
        raise CIRefused(f"no artifact named test-results-{n} for attempt {attempt} (want exactly one)")
    if len(arts) > executions:
        raise CIRefused(f"{len(arts)} artifacts named test-results-{n} for {executions} execution(s) of the shard")
    found = []
    for meta in arts:
        a, z, xml, prov = _artifact(n, meta, run, ci_base, fetch)
        if len(arts) == 1 or prov.get("asmh.github_run_attempt") == str(attempt):
            found.append((a, z, xml, prov))
    if len(found) != 1:
        raise CIRefused(f"{len(found)} test-results-{n} artifacts of run {run_id} are the report of attempt {attempt} "
                        "(want exactly one)")
    a, z, xml, prov = found[0]
    ci = {**ci_base, "shard": n, "job_id": job["job_id"], "job_name": job["job_name"], "job_conclusion": job["conclusion"],
          "artifact_id": a["id"], "artifact_name": a["name"], "artifact_digest": a["digest"],
          "xml_sha256": hashlib.sha256(xml).hexdigest()}
    why = _check_embedded(prov, ci, tree)
    if why:
        raise CIRefused(why)
    return ci, z, xml


def _artifact(n: int, meta: dict, run: dict, ci_base: dict, fetch: Callable[[str], bytes]):
    """One test-results-n artifact of the run, its zip checked against the digest GitHub reports: (artifact, zip,
    report, embedded provenance)."""
    run_id, head = ci_base["run_id"], ci_base["head_sha"]
    a = _json(fetch, f"repos/{CI_REPO}/actions/artifacts/{meta.get('id')}")
    wr = a.get("workflow_run") or {}
    if a.get("name") != f"test-results-{n}" or a.get("id") != meta.get("id"):
        raise CIRefused(f"artifact {meta.get('id')} is not test-results-{n}")
    if wr.get("id") != run_id or wr.get("head_sha") != head or wr.get("repository_id") != run["repository"].get("id"):
        raise CIRefused(f"artifact {a['id']} does not belong to run {run_id} of {CI_REPO} at {head[:12]}")
    if a.get("expired"):
        raise CIRefused(f"artifact {a['id']} has expired")
    digest = a.get("digest")
    if not isinstance(digest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise CIRefused(f"artifact {a['id']}: GitHub reports no sha256 digest ({digest!r})")
    try:
        z = fetch(f"repos/{CI_REPO}/actions/artifacts/{a['id']}/zip")
    except CIRefused:
        raise
    except Exception as ex:   # noqa: BLE001
        raise CIRefused(f"artifact {a['id']}: download failed ({ex})") from None
    if len(z) > MAX_ARTIFACT:
        raise CIRefused(f"artifact {a['id']} is larger than {MAX_ARTIFACT} bytes")
    if hashlib.sha256(z).hexdigest() != digest[7:]:
        raise CIRefused(f"artifact {a['id']}: zip SHA-256 {hashlib.sha256(z).hexdigest()[:16]} differs from the digest "
                        f"GitHub reports {digest[7:23]}")
    xml = _zip_member(z, n)
    try:
        prov = _embedded(ET.fromstring(xml))
    except ET.ParseError:
        raise CIRefused(f"test-results-{n}.xml is not a JUnit report (no provenance)") from None
    return a, z, xml, prov


def verify_ci(root: Path = ROOT, record_path: Path | None = None, fetch: Callable[[str], bytes] = gh_api,
              download: bool = False) -> dict:
    """The reviewer's check: every CI record re-checked offline and against GitHub as it is now (run, job, artifact
    id, name, digest, head_sha; with download, the artifact bytes against the stored zip)."""
    record_path = record_path or root / RECORD
    d = _read_record(record_path)
    candidate = git(root, "rev-parse", "HEAD") or ""
    problems: list[str] = []
    recs = [r for r in d.get("records") or [] if r.get("source") == "CI"]
    # CP25-05: the recorded attempt inventory of every head with CI records is re-fetched from GitHub and must be
    # exactly GitHub's (an attempt missing from the record, an older copy or an edited one is a problem)
    inventories, inv_problems = _inventories(d, root, candidate)
    problems += inv_problems
    heads = sorted({(r.get("ci") or {}).get("head_sha") for r in recs if (r.get("ci") or {}).get("head_sha")}
                   | set(inventories))
    for head in heads:
        mine = inventories.get(head)
        if mine is None:
            problems.append(f"no CI attempt inventory recorded for head {str(head)[:12]} (run ingest-ci again)")
            continue
        try:
            theirs = attempt_inventory(head, fetch)
        except CIRefused as ex:
            problems.append(f"CI attempt inventory {head[:12]}: GitHub's history cannot be read ({ex})")
            continue
        if theirs["digest"] != mine["digest"]:
            problems.append(f"CI attempt inventory {head[:12]} differs from GitHub's: "
                            + "; ".join(_inventory_diff(mine, theirs))[:1500])
    for rec in recs:
        name = rec.get("junit")
        why = _check_record(rec, root, candidate)
        if why:
            problems.append(f"{name}: {why}")
            continue
        cover = _not_covered(rec, inventories)
        if cover:
            problems.append(f"{name}: {cover}")
            continue
        ci = rec["ci"]
        try:
            run = _json(fetch, f"repos/{CI_REPO}/actions/runs/{ci['run_id']}")
            _check_run(run, ci["run_id"])
            if run["head_sha"] != ci["head_sha"]:
                raise CIRefused(f"run head_sha {run['head_sha'][:12]} is not the recorded {ci['head_sha'][:12]}")
            jobs = _json(fetch, f"repos/{CI_REPO}/actions/runs/{ci['run_id']}/attempts/{ci['run_attempt']}/jobs"
                                "?per_page=100").get("jobs") or []
            j = next((x for x in jobs if x.get("id") == ci["job_id"]), None)
            if j is None or j.get("name") != ci["job_name"] or j.get("conclusion") != "success":
                raise CIRefused(f"job {ci['job_id']} is not a successful {ci['job_name']} of the recorded attempt")
            a = _json(fetch, f"repos/{CI_REPO}/actions/artifacts/{ci['artifact_id']}")
            wr = a.get("workflow_run") or {}
            if a.get("id") != ci["artifact_id"] or a.get("name") != ci["artifact_name"]:
                raise CIRefused(f"artifact {ci['artifact_id']} is not {ci['artifact_name']}")
            if a.get("digest") != ci["artifact_digest"]:
                raise CIRefused(f"artifact digest on GitHub {a.get('digest')} differs from the recorded "
                                f"{ci['artifact_digest']}")
            if wr.get("id") != ci["run_id"] or wr.get("head_sha") != ci["head_sha"]:
                raise CIRefused("the artifact's run or head_sha on GitHub differs from the record")
            if a.get("expired"):
                raise CIRefused(f"artifact {ci['artifact_id']} has expired on GitHub (it can no longer be re-verified)")
            if download:
                try:
                    z = fetch(f"repos/{CI_REPO}/actions/artifacts/{ci['artifact_id']}/zip")
                except Exception as ex:   # noqa: BLE001
                    raise CIRefused(f"download failed ({ex})") from None
                if hashlib.sha256(z).hexdigest() != ci["artifact_digest"][7:] or z != (root / ci["zip"]).read_bytes():
                    raise CIRefused("the downloaded artifact differs from the recorded digest or the stored zip")
        except CIRefused as ex:
            problems.append(f"{name}: {ex}")
    return {"checked": len(recs), "problems": problems}


def _inventory_diff(mine: dict, theirs: dict) -> list[str]:
    """What differs between a recorded inventory and GitHub's, per run and attempt."""
    a = {r["run_id"]: r for r in mine.get("runs") or []}
    b = {r["run_id"]: r for r in theirs.get("runs") or []}
    out = [f"run {k} (attempts {[x['attempt'] for x in b[k]['attempts']]}) is missing from the record"
           for k in sorted(set(b) - set(a))]
    out += [f"run {k} is not listed by GitHub for the head" for k in sorted(set(a) - set(b))]
    for k in sorted(set(a) & set(b)):
        if a[k] != b[k]:
            xa = {x.get("attempt"): x for x in a[k].get("attempts") or []}
            xb = {x.get("attempt"): x for x in b[k].get("attempts") or []}
            bad = [n for n in sorted(set(xa) | set(xb)) if xa.get(n) != xb.get(n)]
            out.append(f"run {k} attempt(s) {bad} differ" if bad else f"run {k} differs")
    return out or ["the inventories differ"]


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
    g = sub.add_parser("ingest", help="record a LOCAL (builder-attested) JUnit report")
    g.add_argument("junit", type=Path)
    c = sub.add_parser("ingest-ci", help="download and record the python-shard reports of a GitHub Actions run")
    c.add_argument("run_id", type=int)
    c.add_argument("--shards", type=int, nargs="*", default=None)
    c.add_argument("--candidate", default=None, help="candidate commit (default HEAD)")
    v = sub.add_parser("verify-ci", help="re-check every CI record against GitHub (the reviewer's check)")
    v.add_argument("--download", action="store_true", help="also re-download each artifact and compare the bytes")
    a = ap.parse_args(argv)
    if a.cmd == "ingest":
        print(json.dumps({k: v for k, v in ingest(a.junit, ROOT).items() if k != "nodes"}, indent=1))
        return 0
    if a.cmd == "ingest-ci":
        try:
            out = ingest_ci(a.run_id, ROOT, candidate=a.candidate, shards=a.shards)
        except CIRefused as ex:
            print(json.dumps({"run_id": a.run_id, "refused": str(ex)}, indent=1))
            return 1
        out["recorded"] = [{k: v for k, v in r.items() if k != "nodes"} | {"nodes": len(r["nodes"])}
                           for r in out["recorded"]]
        print(json.dumps(out, indent=1))
        return 1 if out["refused"] or not out["recorded"] else 0
    if a.cmd == "verify-ci":
        out = verify_ci(ROOT, download=a.download)
        print(json.dumps(out, indent=1))
        return 1 if out["problems"] else 0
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
