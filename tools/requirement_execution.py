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
         the artifact zip, requires its SHA-256 to equal the artifact `digest` GitHub reports, requires the member
         test-results-N.xml (and nothing else but, optionally, test-results-N.scenario-hits.json, which must agree
         with the report's scenario-hit records: CP25-03), and requires the report's embedded provenance to name that commit, its tree, a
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
         in another is FLAKY, never a pass. Checkpoint 28 (Y10): a shard job that GitHub's job listing shows CANCELLED
         BEFORE its test step started (ci_stage: conclusion cancelled, a well-formed step list with exactly one test
         step of its shard, skipped, nothing run after it but GitHub's post steps and the always() upload step) is
         recorded with its step list and stage CANCELLED: listed, not a failure, not a pass. Any other non-success
         shard job is a failure (stage FAILED, fail closed). An incomplete history (truncated list, unfinished run,
         unreadable attempt or failed job log) is refused; runs of another repository or workflow in GitHub's answer are refused. Every
         run whose event tests the head commit (HEAD_EVENTS: push, schedule, workflow_dispatch: a nightly or
         dispatch run of the head is part of the history) is read; a pull_request / pull_request_target run (GitHub's
         merge commit) or a run of another head repository is listed as excluded with the reason; any other event
         is refused.
  KVM    `ingest-kvm RUN_ID` only (CP25-06). Through the GitHub API it checks that the run is a finished push,
         schedule or workflow_dispatch run of pmgarg/asmh (repository and head repository) of one of the KVM workflows
         (KVM_WORKFLOWS: .github/workflows/kvm-eval-trial.yml, kvm-verify-executor.yml, kvm-role-sandbox.yml,
         kvm-pf01-reference.yml (CR-0034: the NFR-PF-01 reference host, runner pmgarg only)), that
         its head_sha is the candidate (or an outputs-only ancestor), that the workflow's job of the run's attempt
         concluded success on the self-hosted KVM runner class (job labels self-hosted, linux, kvm, asmh-free; runner
         name and group not GitHub-hosted), and that exactly one artifact kvm-results-<workflow> belongs to that run;
         it downloads the zip, requires its SHA-256 to equal the digest GitHub reports, requires provenance.json
         (written by `provenance` in the workflow before the tests) to name that commit, its tree, a clean tree and that
         run id / attempt / repository / workflow, and re-derives the cells from the workflow's own reports (the
         eval trial's JUnit of tests/dev/kvm_*.py, the verification executor's selftest cells, the role sandbox's
         per-AT verdicts) with the receipt verdict (KVM_EVAL_TRIAL_MICROVM_OK / MICROVM_VERIFICATION_EXECUTOR_OK /
         PASS). It stores the zip (kvm-<run>-<workflow>.zip) and records SHA, workflow, attempt, job, runner (id,
         name, group, labels, class), artifact id, digest, member digests, receipts and cells, with the workflow's
         KVM ATTEMPT INVENTORY (`kvm_inventories`, one per workflow and head SHA, digest like the CI one): every run of
         that workflow for the exact head SHA, every attempt, the KVM job's conclusion, its GitHub step list and its
         STAGE (CP26 re-review: SUCCESS / CANCELLED / PRECONDITION_FAILED: a step before the workflow's first test
         step failed and no test step ran, e.g. the separation canary / TEST_FAILED: anything else, fail closed; see
         kvm_stage). A KVM record counts only as an execution its inventory lists as successful; any failed attempt or
         run of the candidate is a failed outcome of every cell of that workflow (FLAKY beside a pass), except, under
         KVM_PRECONDITION_POLICY "A" (CR-0031, approved 2026-12-21), a job that failed in one of the CR-0031
         allow-listed pre-test steps of its workflow with no test step run (kvm_precondition_exclusion): listed in the
         inventory, the checklist and the verdict request with stage, failed step and CR-0031, not counted. A
         cancelled/skipped job is listed, not a failure.
         `ingest-kvm` of a failed run records its inventory (and no evidence record). verify-ci re-fetches the
         inventories. A workflow run that uploads no kvm-results artifact is refused (BLOCKED KVM): the protected
         patch cp26-kvm-evidence-upload.patch makes the three workflows upload it. A map node kvm:<workflow>:<cell>
         is executed only by a passing KVM record; LOCAL and CI records never execute a KVM-only node.
Offline (the checklist) a CI or KVM record is re-checked against its stored zip: zip SHA-256 = recorded digest, report =
the zip's member, embedded run id / repository = recorded. A builder who forges report, zip and record together is
NOT detectable offline; `verify-ci` re-reads each artifact's metadata from GitHub (id, name, digest, run, head_sha,
job conclusion; `--download` re-downloads and compares the bytes) and is what an independent reviewer runs. The
checklist labels every CI record "CI (verify with tools/requirement_execution.py verify-ci)" for that reason. The same
holds for the attempt inventory: offline only its digest and its consistency with the records are checked (a forged,
self-consistent inventory is the named residual); verify-ci re-fetches it from GitHub and names every difference (an
attempt missing from the record, an older copy, an edited one).
Runtime scenario evidence (CP25-03): each testcase of a report made by tools/run_tests.py carries the node's
scenario-hit record (HITS_PROP, written by the test plugin tests/dev/scenario_hits.py): which marked assertion
statements executed in the node and which composition roots it called. verify() hands it to the checklist with each
node result (scenario_hit_problem / composition_call_problem); being inside the report, it is covered by the same
digests (and, for CI, by GitHub's artifact digest).
Pull-request runs test GitHub's merge commit, not the head commit, so their reports never match head_sha: use a push
run of the candidate.

  python tools/requirement_execution.py run    [--map ...] [--files-per-batch 8]   # LOCAL run of the mapped nodes
  python tools/requirement_execution.py ingest JUNIT                              # LOCAL report
  python tools/requirement_execution.py ingest-ci RUN_ID [--shards 0 1 2 3] [--candidate SHA]
  python tools/requirement_execution.py ingest-kvm RUN_ID [--candidate SHA]           # a KVM workflow run
  python tools/requirement_execution.py provenance --out PATH                     # in a KVM workflow, before tests
  python tools/requirement_execution.py verify-ci [--download]                    # CI and KVM records vs GitHub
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
from functools import lru_cache
from pathlib import Path
from typing import Callable, Collection

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE_DIR = "candidates/integration/phase1-execution"
RECORD = "candidates/integration/phase1-requirement-execution.json"
FORMAT = "asmh-requirement-execution/1"
# Prose hand-off documents written after the candidate's CI run (they quote its run and the checklist counts). They
# are read by people only: no code or test opens them (tests/dev/test_cp24_requirement_ci_evidence.py checks that).
HANDOFF_DOCS = ("candidates/integration/checkpoint-2026-12-19-24.md",
                "candidates/integration/cp24-owner-ledger-request.md",
                "candidates/integration/checkpoint-2026-12-20-25.md",
                "candidates/integration/cp25-owner-ledger-request.md",
                "candidates/integration/checkpoint-2026-12-20-26.md",
                "candidates/integration/cp26-owner-ledger-request.md",
                "candidates/integration/checkpoint-2026-12-21-27.md",
                "candidates/integration/cp27-owner-ledger-request.md")
# The reviewer's signed verdicts (tools/requirement_verdict.py) are outputs too: each binds its own candidate and the
# digests of everything it judged, so adding one never changes what the code and its evidence are.
VERDICT_DIR = "candidates/integration/phase1-requirement-verdicts"
OUTPUT_PATHS = ("candidates/integration/phase1-requirement-checklist.json",
                "candidates/integration/phase1-requirement-checklist.md", RECORD, EVIDENCE_DIR + "/", VERDICT_DIR + "/",
                *HANDOFF_DOCS)
PROPS = ("asmh.commit", "asmh.tree", "asmh.dirty")
CI_REPO = "pmgarg/asmh"
CI_WORKFLOW = ".github/workflows/ci.yml"
CI_JOB = re.compile(r"python-shard \(([0-9]+)\)( \[(push|schedule|workflow_dispatch)\])?")
CI_FIELDS = ("repository", "workflow", "run_id", "run_attempt", "head_sha", "shard", "job_id", "job_name",
             "job_conclusion", "artifact_id", "artifact_name", "artifact_digest", "zip", "xml_sha256")
CI_VERIFY_NOTE = "CI (verify with tools/requirement_execution.py verify-ci)"
MAX_ARTIFACT = 64 * 1024 * 1024
# Checkpoint 25 re-review CP25-03: runtime scenario evidence. tests/dev/scenario_hits.py (a pytest plugin that
# tools/run_tests.py loads; test code) writes, into each testcase of the JUnit report, a property HITS_PROP whose value
# is the node's record: {"format": HITS_FORMAT, "node", "tracer": "sys.monitoring" | null, "lines": [[file, statement
# line, [marker, ..]], ..] (the marked assertion statements that executed in the node's thread), "roots": [the map's
# composition roots "module:Symbol" whose own methods the node's thread called], "files": {file: sha256 of the test
# file the recorder read}}. The record is part of the report, so a CI record carries it inside the artifact GitHub
# digests. A copy of all records (SIDECAR_FORMAT) is written next to the report (test-results-N.scenario-hits.json);
# when the artifact holds it, it must agree with the report's records, which are the evidence.
HITS_PROP = "asmh.scenario_hits"
HITS_FORMAT = "asmh-scenario-hits/1"
SIDECAR_FORMAT = "asmh-scenario-hits-file/1"
TRACER = "sys.monitoring"
# CP25-05: the candidate's CI attempt inventory (every run of CI_WORKFLOW for the exact head SHA, every attempt, every
# shard job, the failing nodes of each failed one), as the GitHub API lists it; kept in the record under ci_inventories
INVENTORY_FORMAT = "asmh-ci-attempts/1"
KVM_INVENTORY_FORMAT = "asmh-kvm-attempts/2"      # /2: per-job steps and stage (CP26 re-review)
INVENTORY_KEYS = ("format", "repository", "workflow", "head_sha", "runs")
# A run of these events tests the head commit itself (ci.yml `on:` push, schedule, workflow_dispatch; the KVM
# workflows push, workflow_dispatch): part of the candidate's attempt history. A pull-request run tests GitHub's merge
# commit, never the head: listed as excluded. Any other event is refused (not known to test the head).
HEAD_EVENTS = ("push", "schedule", "workflow_dispatch")
MERGE_EVENTS = ("pull_request", "pull_request_target")
KVM_NOT_FAILED = ("cancelled", "skipped")      # a KVM job that did not finish its tests: listed, stated, not a failure
# Checkpoint 28 (Y10): stage of a CI python-shard execution, from the job's GitHub step list (the authenticated job
# listing ingest-ci and verify-ci fetch; GitHub's runner writes it for the protected ci.yml). See ci_stage.
CI_TEST_STEP = "Developer and acceptance tests, shard"     # ci.yml: "<this> ${{ matrix.shard }}/4 (...)"
CI_UPLOAD_STEP = re.compile(r"Run actions/upload-artifact@[0-9a-f]{40}")   # ci.yml's `if: always()` report upload
CI_STAGES = ("SUCCESS", "CANCELLED", "FAILED")
# pytest's short test summary lines in a GitHub job log ("<timestamp> FAILED tests/x.py::test - reason")
FAILED_LINE = re.compile(r"^(?:\d{4}-\d\d-\d\dT[0-9:.]+Z )?(?:FAILED|ERROR) (tests/.*)$")
# P0B-02: what the line names: a file or test without a space, or a test case whose id in brackets may hold any text
FAILED_NODE = re.compile(r"(tests/[^\s\[]+(?:\[.*?\])?)(?: - |$)")


def git(root: Path, *args: str) -> str | None:
    r = subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True)
    return r.stdout.rstrip() if r.returncode == 0 else None     # rstrip: porcelain lines start with a space


def is_output(path: str) -> bool:
    return any(path == p or (p.endswith("/") and path.startswith(p)) for p in OUTPUT_PATHS)


def dirty_paths(root: Path) -> list[str]:
    # V-IA-04: --no-renames names a moved file at both its places (its old name is what is missing), -z gives every name unquoted
    r = subprocess.run(["git", "-C", str(root), "status", "--porcelain", "-z", "--no-renames", "--untracked-files=all"],
                       capture_output=True)
    if r.returncode != 0:
        return ["<not a git work tree>"]
    return [os.fsdecode(x)[3:] for x in r.stdout.split(b"\0") if x]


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
    return _outcomes(ET.parse(junit).getroot(), root)


def _outcomes(root_el: ET.Element, root: Path = ROOT) -> dict[str, str]:
    out: dict[str, str] = {}
    for tc in root_el.iter("testcase"):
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


def _hit_values(tc: ET.Element) -> list[str]:
    return [q.get("value") or "" for props in tc.findall("properties") for q in props.findall("property")
            if q.get("name") == HITS_PROP]


def scenario_hits(junit: Path, root: Path = ROOT) -> dict[str, object]:
    """pytest node id -> its scenario-hit record (a dict, checked by scenario_hit_problem) or why it is unusable (a
    string), from the testcase properties of a JUnit report. A node without the property is absent."""
    return scenario_hits_of(ET.parse(junit).getroot(), root)


def kvm_scenario_hits(rec: dict, root: Path = ROOT) -> dict[str, object]:
    """The scenario-hit records inside a KVM record's JUnit member (the eval trial's report, run with the recorder
    plugin: cp26-kvm-evidence-upload.patch), read from the stored zip whose digest ingest-kvm and the offline check
    bind; {} for a workflow without a JUnit report or an unreadable zip (its cases then show no hit, fail closed)."""
    wf = Path(str((rec.get("kvm") or {}).get("workflow") or "")).stem
    member = (KVM_WORKFLOWS.get(wf) or {}).get("junit")
    if not member:
        return {}
    try:
        with zipfile.ZipFile(root / rec["junit"]) as z:
            return scenario_hits_of(ET.fromstring(z.read(member)), root)
    except (OSError, KeyError, zipfile.BadZipFile, ET.ParseError):
        return {}


def scenario_hits_of(root_el: ET.Element, root: Path = ROOT) -> dict[str, object]:
    out: dict[str, object] = {}
    for tc in root_el.iter("testcase"):
        loc = _node_file(tc.get("classname") or "", root)
        vals = _hit_values(tc)
        if loc is None or not vals:
            continue
        node = "::".join([loc[0], *loc[1], tc.get("name") or ""])
        if len(vals) > 1:
            rec: object = "more than one scenario-hit record in the testcase"
        else:
            try:
                rec = json.loads(vals[0])
            except ValueError:
                rec = "malformed scenario-hit record (not JSON)"
            if not isinstance(rec, (dict, str)):
                rec = "malformed scenario-hit record (not an object)"
        if node in out and out[node] != rec:
            rec = "conflicting scenario-hit records for one node"
        out[node] = rec
    return out


def sidecar_problem(xml: bytes, side: bytes) -> str | None:
    """None when an artifact's scenario-hits file holds exactly the records of its report (by their node)."""
    try:
        d = json.loads(side)
        embedded = {}
        for tc in ET.fromstring(xml).iter("testcase"):
            for v in _hit_values(tc):
                rec = json.loads(v)
                if isinstance(rec, dict):
                    embedded[rec.get("node")] = rec
    except (ValueError, ET.ParseError):
        return "the artifact's scenario-hits file or its report's records are not readable JSON / XML"
    if not isinstance(d, dict) or d.get("format") != SIDECAR_FORMAT or not isinstance(d.get("nodes"), dict):
        return f"the artifact's scenario-hits file is not {SIDECAR_FORMAT}"
    if d["nodes"] != embedded:
        return ("the artifact's scenario-hits file disagrees with the records inside its report (the report's records "
                "are the evidence)")
    return None


def _ci_scenario_records(target: str, results: dict[str, list[dict]]) -> list[dict]:
    # a CI-collected node's records come from CI; a tests/dev/kvm_*.py node's only from its KVM workflow run (CP25-06)
    return [r for r in node_result(target, results)[1] if r.get("source") in ("CI", "KVM")]


def _record_problem(r: dict) -> str | None:
    h = r.get("scenario")
    if h is None:
        return ("no scenario-hit record for the node (tests/dev/scenario_hits.py records which marked assertions "
                "executed; a report without it proves no assertion ran)")
    if isinstance(h, str):
        return h
    if not isinstance(h, dict) or h.get("format") != HITS_FORMAT or not isinstance(h.get("lines"), list) \
            or not isinstance(h.get("files"), dict) or not isinstance(h.get("roots"), list):
        return f"malformed scenario-hit record (not {HITS_FORMAT})"
    if h.get("node") != r.get("node"):
        return f"the scenario-hit record is another node's ({str(h.get('node'))[:120]})"
    if h.get("tracer") != TRACER:
        return f"the scenario-hit record was made without a working tracer (tracer {h.get('tracer')!r})"
    return None


def scenario_hit_problem(target: str, file: str, line: int, marker: str, results: dict[str, list[dict]],
                         root: Path = ROOT) -> str | None:
    """None when EVERY CI record of the node (exact case) carries that node's record showing the marked assertion
    statement `file`:`line` with `marker` executed, recorded on the candidate's bytes of `file`; else why not."""
    recs = _ci_scenario_records(target, results)
    if not recs:
        return "no CI record of the node"
    try:
        cur = sha256(root / file)
    except OSError:
        return f"{file} is not readable"
    for r in recs:
        where = f"{r['junit']} ({r.get('node')})"
        why = _record_problem(r)
        if why:
            return f"{where}: {why}"
        h = r["scenario"]
        if not any(isinstance(x, list) and len(x) == 3 and x[0] == file and x[1] == line and isinstance(x[2], list)
                   and marker in x[2] for x in h["lines"]):
            return f"{where}: the marked assertion {file}:{line} '{marker}' was not executed in the node (no hit)"
        if h["files"].get(file) != cur:
            return (f"{where}: the hit was recorded on an older copy of {file} (its digest differs from the "
                    "candidate's file)")
    return None


def composition_call_problem(target: str, results: dict[str, list[dict]], roots, every: bool) -> str | None:
    """None when the node's CI records show its thread called a production composition root (`roots`: "module:Symbol"
    of the map) at run time: in every record (every=True, an exact case) or in at least one (a node and its cases)."""
    want = {x for x in roots or [] if isinstance(x, str)}
    recs = _ci_scenario_records(target, results)
    if not recs:
        return "no CI record of the node"
    bad = []
    for r in recs:
        why = _record_problem(r)
        if not why and not (set(map(str, r["scenario"]["roots"])) & want):
            why = f"the tracer saw no call of a composition root ({', '.join(sorted(want))})"
        if why:
            bad.append(f"{r['junit']} ({r.get('node')}): {why}")
    if bad and (every or len(bad) == len(recs)):
        return "no runtime record that the test called a composition root: " + bad[0]
    return None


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
    if Path(junit).name.startswith(("ci-", "kvm-")):
        raise ValueError(f"{rel}: the ci-* / kvm-* names are reserved for artifacts downloaded by ingest-ci / ingest-kvm")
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


def _changed_paths(root: Path, commit: str, candidate: str) -> list[str] | None:
    """Every path that differs between two commits, or None when git cannot tell (never "nothing changed"). P0EV-03: a
    moved file counts under both names and names are read unquoted (-z)."""
    r = subprocess.run(["git", "-C", str(root), "diff", "--no-renames", "--name-only", "-z", commit, candidate],
                       capture_output=True)
    return None if r.returncode else [os.fsdecode(x) for x in r.stdout.split(b"\0") if x]


def candidate_equivalent(commit: str, candidate: str, root: Path) -> str | None:
    """None when evidence produced at `commit` describes the candidate's code, else why not."""
    if commit == candidate:
        return None
    if git(root, "merge-base", "--is-ancestor", commit, candidate) is None:
        return f"stale: commit {commit[:12]} is not the candidate {candidate[:12]} nor its ancestor"
    changed = _changed_paths(root, commit, candidate)
    if changed is None:
        return f"stale: the files changed between {commit[:12]} and the candidate {candidate[:12]} cannot be read"
    other = [p for p in changed if not is_output(p)]
    if other:
        return (f"stale: commit {commit[:12]} differs from the candidate {candidate[:12]} in {len(other)} file(s) "
                f"outside the checklist outputs (e.g. {other[0]})")
    return None


# CR-0047 (owner speed-up decision 2026-12-24, item 3): a run of KVM workflow W at an ancestor of the candidate still
# describes the candidate when every file that differs between them is KVM-INERT for W: a checklist output, a
# requirement/ledger/CR paper (KVM_INERT_DIRS, KVM_INERT_FILES), a Markdown file outside the code trees, ANOTHER
# workflow file under .github/workflows/, or a test module `test_*.py` under tests/ or tools/ outside kvm_closure at both
# commits. Everything else (asmh/, evals/, W's own workflow file, the rest of .github/, lock files, data files under tests/
# or tools/, any file in W's closure, anything unparsable) is KVM-relevant: W must run again. The closure follows only what
# source text names, and a harness can load a helper in ways no text shows (importlib, a shell script, a copied folder, a name
# put together while it runs). So (DEC28, CR-0100) a .py file under tests/ or tools/ that is no test module counts as such a
# dependency although the closure does not hold it, and so does a file whose name, or a CR paper whose path, stands anywhere in
# the text of a closure file (kvm_named). And a test module is inert only when the closure is shown to be complete (kvm_open): with a
# load that is not resolved, or a test discovery, every changed test module counts too. CI evidence keeps the exact rule
# (candidate_equivalent): only KVM records use this one.
KVM_INERT_DIRS = ("candidates/", "governance/change-requests/", "governance/handoffs/")
KVM_INERT_FILES = ("governance/implementation-ledger.json",)
KVM_CODE_TREES = ("asmh/", "evals/", "tests/", "tools/", ".github/")
_KVM_PY_PATH = re.compile(r"(?<![A-Za-z0-9_./-])((?:tests|tools)/[A-Za-z0-9_/.-]+\.py)")
_KVM_MODULE = re.compile(r"(?:tests|tools)(?:\.[A-Za-z_][A-Za-z0-9_]*)+")


def _git_blobs(root: Path, rev: str) -> dict[str, str]:
    """{path: blob id} of the commit's files, names unquoted."""
    r = subprocess.run(["git", "-C", str(root), "ls-tree", "-r", "-z", rev], capture_output=True)
    rows = (os.fsdecode(x).partition("\t") for x in r.stdout.split(b"\0") if x) if r.returncode == 0 else ()
    return {name: meta.split()[2] for meta, _, name in rows}


def _module_files(mod: str, files: Collection[str]) -> list[str]:
    base = mod.replace(".", "/")
    return [f for f in (base + ".py", base + "/__init__.py") if f in files]


@lru_cache(maxsize=None)
def _names_in(root: Path, blob: str, pkg: str) -> tuple[frozenset[str], frozenset[str]] | None:
    """(modules, paths) that the Python source `blob`, a file of package `pkg`, imports or names: every imported module (also a bare
    name, which harness files use after a `sys.path.insert`), the tests.* and tools.* modules and the paths under tests/ and tools/ in
    its strings, and a string that is only a file name `x.py`; None when it cannot be read or parsed. Kept by the blob's id, which is its content: the same file of another commit is not read
    and parsed again (the checklist asks for the closure of every KVM record's commit)."""
    import ast
    src = git(root, "cat-file", "blob", blob)
    try:
        tree = ast.parse(src if src is not None else "\0")
    except (SyntaxError, ValueError):
        return None
    mods: set[str] = set()
    paths: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            mods |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                parts = pkg.split(".")
                if node.level - 1 > len(parts):
                    return None
                stem = ".".join(parts[:len(parts) - (node.level - 1)])
                base = f"{stem}.{node.module}" if node.module else stem
            else:
                base = node.module or ""
            mods |= {base} | {f"{base}.{a.name}" for a in node.names}
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            mods |= set(_KVM_MODULE.findall(node.value))
            paths |= set(_KVM_PY_PATH.findall(node.value))
            if re.fullmatch(r"\w+\.py", node.value):
                mods.add(node.value[:-3])
    return frozenset(mods - {""}), frozenset(paths)


def kvm_closure(root: Path, rev: str, workflow: str) -> set[str] | None:
    """The .py files under tests/ and tools/ the KVM workflow file `workflow` at `rev` can execute: the files it
    names, every conftest.py and package __init__.py under tests/ and tools/, and transitively every tests.* / tools.*
    module they import (absolute or relative) or name as a module string or a tests/ or tools/ path, and every module they
    import, or file they name, by its bare name that lies in their own folder, in tools/ or in tests/dev/ (FR-16-1). None when a
    file of the closure cannot be read or parsed (the caller then treats every changed file as relevant)."""
    commit = git(root, "rev-parse", "--verify", "-q", f"{rev}^{{commit}}")
    got = _closure_at(root, commit, workflow) if commit else None
    return None if got is None else set(got)


@lru_cache(maxsize=None)
def _closure_at(root: Path, commit: str, workflow: str) -> frozenset[str] | None:
    """kvm_closure at an exact commit (its id, never a name that can move)."""
    files = _git_blobs(root, commit)
    if not files:
        return None

    def of_module(mod: str) -> set[str]:                     # a package's __init__ runs on import of its children
        parts = mod.split(".")
        return {f for i in range(1, len(parts) + 1) for f in _module_files(".".join(parts[:i]), files)}
    todo = {f for f in files if f.startswith(("tests/", "tools/")) and f.endswith(("/conftest.py", "/__init__.py"))}
    if workflow in files:
        text = git(root, "cat-file", "blob", files[workflow])
        if text is None:
            return None
        todo |= {m for m in _KVM_PY_PATH.findall(text) if m in files}
        for m in _KVM_MODULE.findall(text):                  # `-p tests.dev.scenario_hits`, `python -m tools.x`
            todo |= of_module(m)
    seen: set[str] = set()
    while todo:
        f = todo.pop()
        if f in seen:
            continue
        seen.add(f)
        pkg = f.rsplit("/", 1)[0].replace("/", ".")
        names = _names_in(root, files[f], pkg)
        if names is None:
            return None
        todo |= {p for p in names[1] if p in files}
        for m in names[0]:
            if m.split(".")[0] in ("tests", "tools"):
                todo |= of_module(m)
            else:                                            # `sys.path.insert(0, ".../tools"); import qualify_slice`
                for folder in {pkg, "tools", "tests.dev"}:
                    todo |= of_module(f"{folder}.{m}")
    return frozenset(seen)


@lru_cache(maxsize=None)
def _words_in(root: Path, blob: str) -> frozenset[str] | None:
    """The words of a text (letters, digits and `_`) and its paths under governance/change-requests/, kept by the blob's id like _names_in."""
    text = git(root, "cat-file", "blob", blob)
    return None if text is None else frozenset(re.findall(r"\w+", text)) | frozenset(
        re.findall(r"governance/change-requests/[\w./-]*\w", text))


@lru_cache(maxsize=None)
def _closure_words(root: Path, commit: str, workflow: str) -> frozenset[str] | None:
    """Every such word and path in the closure files of the workflow at an exact commit, and in the workflow file."""
    files, closure = _git_blobs(root, commit), _closure_at(root, commit, workflow)
    got = [None] if closure is None else [_words_in(root, files[f]) for f in closure | ({workflow} & set(files))]
    return None if None in got else frozenset().union(*got)


def kvm_named(root: Path, rev: str, workflow: str, paths: Collection[str]) -> set[str] | None:
    """Those of `paths` that a closure file of `workflow` at `rev`, or the workflow file, names in its text (code, string or comment): a
    test module by its bare name, a paper by its path. None when a file cannot be read."""
    commit = git(root, "rev-parse", "--verify", "-q", f"{rev}^{{commit}}")
    words = _closure_words(root, commit, workflow) if commit else None
    return None if words is None else {p for p in paths if (Path(p).stem if p.endswith(".py") else p) in words}


# CR-0100: a test module outside the closure is inert only when the closure is SHOWN to hold all that the workflow loads: every step
# of the workflow and every line of a closure file is of a kind listed here. Anything else (another library, a started process, a listed
# folder, asmh/ itself, a shell script) can load or discover a test module, so it leaves the question open.
_KVM_PLAIN_IMPORTS = frozenset(
    "__future__ abc base64 collections copy dataclasses datetime decimal enum fractions functools hashlib hmac itertools json math operator "
    "pathlib pytest re secrets statistics string struct textwrap time typing uuid".split())
_KVM_LOADING_NAMES = frozenset(
    "__builtins__ __import__ __loader__ __spec__ attrgetter breakpoint builtins compile eval exec getattr glob globals importlib importorskip "
    "inspect iterdir locals main methodcaller os pytest_plugins pytester rglob run_path syspath_prepend testdir vars walk".split())
_KVM_PLAIN_SYS = frozenset("argv byteorder executable exit maxsize platform stderr stdin stdout version version_info".split())
_KVM_STEP_WORD = re.compile(r"python3?|-[BIqv]|-m|-p|pytest|((?:tests|tools)/[\w/.-]+\.py)(?:::\w+)*|((?:tests|tools)(?:\.\w+)+)")


@lru_cache(maxsize=None)
def _loads_in(root: Path, blob: str) -> tuple[str | None, frozenset[str]]:
    """(the first thing in the Python source `blob` that can load or list files no text names, or None; the first names of the libraries
    it imports), kept by the blob's id like _names_in. A load whose module is a text constant is resolved: the closure follows it."""
    import ast
    try:
        tree = ast.parse(git(root, "cat-file", "blob", blob) or "")
    except (SyntaxError, ValueError):
        return "a file that cannot be parsed", frozenset()
    libs: set[str] = set()
    plain: set[ast.AST] = set()                              # parts of a load that is resolved
    for node in ast.walk(tree):                              # goes from the outside in: a call comes before its parts
        if node in plain:
            continue
        line = f"line {getattr(node, 'lineno', 0)}"
        if isinstance(node, ast.Import):
            libs |= {a.name.split(".")[0] for a in node.names} - {"sys", "importlib"}
            if any(a.name.split(".")[0] in ("sys", "importlib") and (a.asname or "." in a.name) for a in node.names):
                return f"{line}: {ast.unparse(node)}", frozenset()
            continue
        if isinstance(node, ast.ImportFrom):
            if not node.level:
                libs.add((node.module or "").split(".")[0])
            if _KVM_LOADING_NAMES & {a.name for a in node.names} or any(a.name == "*" for a in node.names):
                return f"{line}: {ast.unparse(node)}", frozenset()
            continue
        if isinstance(node, ast.Call) and not node.keywords and all(isinstance(a, ast.Constant) for a in node.args):
            call = ast.unparse(node.func)
            if call == "importlib.import_module" and len(node.args) == 1 and _KVM_MODULE.fullmatch(str(node.args[0].value)) \
                    or call == "sys.path.insert" and len(node.args) == 2 and node.args[1].value in ("tools", "tests/dev"):
                plain |= set(ast.walk(node.func))
                continue
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "sys" and node.attr in _KVM_PLAIN_SYS:
            plain.add(node.value)
            continue
        name = node.id if isinstance(node, ast.Name) else node.attr if isinstance(node, ast.Attribute) else \
            node.name if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) else node.arg if isinstance(node, ast.arg) else ""
        if name in _KVM_LOADING_NAMES or name == "sys" or name.startswith("pytest_col") \
                or isinstance(node, ast.Attribute) and name.startswith("__"):
            return f"{line}: {name}", frozenset()
    return None, frozenset(libs)


def _step_open(text: str, files: Collection[str]) -> str | None:
    """The first command of a workflow step that does more than start named Python files of the repository, or None."""
    import shlex
    for cmd in text.replace("\\\n", " ").splitlines():
        try:
            words = shlex.split(cmd, comments=True)
        except ValueError:
            return cmd.strip()
        hits = [_KVM_STEP_WORD.fullmatch(w) for w in words]
        named = [m[1] for m in hits if m and m[1]]
        if words and (words[0] not in ("python", "python3") or None in hits or any(f not in files for f in named)
                      or not named and ("pytest" in words or not any(m[2] for m in hits))):       # pytest without a file discovers
            return cmd.strip()
    return None


@lru_cache(maxsize=None)
def _open_at(root: Path, commit: str, workflow: str) -> str | None:
    """Why the closure of `workflow` at an exact commit is not shown to hold every file the workflow loads, or None when it is."""
    import yaml
    files, closure = _git_blobs(root, commit), _closure_at(root, commit, workflow)
    if closure is None or workflow not in files:
        return f"{workflow} or its closure cannot be read"
    try:
        doc = yaml.safe_load(git(root, "cat-file", "blob", files[workflow]) or "")
        jobs = doc["jobs"].values()
        extra = set(doc) - {"name", "on", True, "permissions", "concurrency", "jobs"}
        for job in jobs:
            extra |= set(job) - {"name", "if", "needs", "runs-on", "timeout-minutes", "permissions", "steps"}
            for step in job["steps"]:
                extra |= set(step) - {"name", "id", "if", "uses", "with", "run", "timeout-minutes"}
                if not re.match(r"actions/[\w-]+@", step.get("uses", "actions/x@")):
                    return f"{workflow}: {step['uses']}"
                if why := _step_open(step.get("run", ""), files):
                    return f"{workflow}: {why[:120]}"
    except (yaml.YAMLError, AttributeError, KeyError, TypeError):
        return f"{workflow} is of no known form"
    if extra:
        return f"{workflow}: {sorted(map(str, extra))[0]}"
    for f in ("pytest.ini", ".pytest.ini", "pyproject.toml", "tox.ini", "setup.cfg"):
        if f in files and re.search(r"addopts[^\n]*(?:-p|tests|tools|pyargs|\[\s*$)", git(root, "cat-file", "blob", files[f]) or "", re.M):
            return f"{f}: addopts"
    for f in sorted(closure):
        why, libs = _loads_in(root, files[f])
        folders = {f.rsplit("/", 1)[0], "tools", "tests/dev"}
        lib = next((x for x in sorted(libs - _KVM_PLAIN_IMPORTS - {"tests", "tools"})
                    if not any(_module_files(f"{folder}/{x}", files) for folder in folders)), None)
        if why or lib:
            return f"{f} {why}" if why else f"{f}: the library {lib}"
    return None


def kvm_open(root: Path, rev: str, workflow: str) -> str | None:
    """Why the closure of `workflow` at `rev` is not established (unresolved dynamic loading or automatic test discovery, CR-0100), else None."""
    commit = git(root, "rev-parse", "--verify", "-q", f"{rev}^{{commit}}")
    return _open_at(root, commit, workflow) if commit else f"no commit {rev[:12]}"


def kvm_inert(path: str, closure: set[str], workflow: str, *, closed: bool = False) -> bool:
    """True when a change to `path` cannot change what the KVM workflow file `workflow` executed (CR-0047, CR-0100). `closure`: with the
    files that closure files name (kvm_named). `closed`: that closure is shown to be complete (kvm_open); a test module is inert only then,
    and so is a program that lies among the papers."""
    if is_output(path) or path in KVM_INERT_FILES:
        return True
    if path.startswith(KVM_INERT_DIRS):
        return path not in closure and (closed or not path.endswith((".py", ".sh", ".yml", ".yaml")))
    if path.startswith(".github/workflows/") and path.count("/") == 2 and path != workflow:
        return True
    if path.startswith(("tests/", "tools/")):
        return closed and re.fullmatch(r"test_\w*\.py", path.rsplit("/", 1)[-1]) is not None and path not in closure
    return path.endswith(".md") and not path.startswith(KVM_CODE_TREES)


def kvm_candidate_equivalent(commit: str, candidate: str, root: Path, workflow: str) -> str | None:
    """None when evidence of the KVM workflow file `workflow` produced at `commit` describes the candidate (CR-0047),
    else why not: the candidate itself, or an ancestor that differs from it only in files inert for that workflow
    (kvm_inert, its closure taken at both commits)."""
    if commit == candidate:
        return None
    if git(root, "merge-base", "--is-ancestor", commit, candidate) is None:
        return f"stale: commit {commit[:12]} is not the candidate {candidate[:12]} nor its ancestor"
    changed = _changed_paths(root, commit, candidate)
    if changed is None:
        return f"stale: the files changed between {commit[:12]} and the candidate {candidate[:12]} cannot be read"
    if all(is_output(p) for p in changed):
        return None
    a, b = kvm_closure(root, commit, workflow), kvm_closure(root, candidate, workflow)
    if a is None or b is None:
        return (f"stale: the KVM closure of {commit[:12]} or {candidate[:12]} cannot be read, so every changed file "
                "counts as KVM-relevant")
    asked = [p for p in changed if p.endswith(".py") or p.startswith("governance/change-requests/")]
    named = [kvm_named(root, rev, workflow, asked) for rev in (commit, candidate)] if asked else [set(), set()]
    if None in named:
        return f"stale: a file of the KVM closure of {commit[:12]} or {candidate[:12]} cannot be read"
    names = a.union(b, *named)
    other = [p for p in changed if not kvm_inert(p, names, workflow)]
    why = ""
    if other and all(kvm_inert(p, names, workflow, closed=True) for p in other):         # only then the answer hangs on it
        if not (why := kvm_open(root, commit, workflow) or kvm_open(root, candidate, workflow) or ""):
            return None
        why = f"; what the workflow loads cannot be established: {why}"
    if other:
        return (f"stale: commit {commit[:12]} differs from the candidate {candidate[:12]} in {len(other)} KVM-relevant "
                f"file(s) (e.g. {other[0]}; CR-0047, CR-0100{why})")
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
    kvm_inventories, kvm_problems = _kvm_inventories(d)
    problems += inv_problems + kvm_problems
    for rec in d.get("records") or []:
        why = _check_record(rec, root, candidate)
        if why:
            problems.append(f"{rec.get('junit')}: {why}")
            continue
        ci, kv = rec.get("ci") or {}, rec.get("kvm") or {}
        cover = _not_covered(rec, inventories) if rec["source"] == "CI" else \
            _kvm_not_covered(rec, kvm_inventories) if rec["source"] == "KVM" else None
        if cover:
            # CP25-05: a CI (or KVM) record outside the candidate's attempt inventory shows no pass; its failures
            # still count
            problems.append(f"{rec['junit']}: {cover}")
            for node, res in rec["nodes"].items():
                if res in ("failed", "error"):
                    passed.setdefault(node, []).append({**_ref(rec, ci, kv), "outcome": res, "uncovered": True})
            continue
        ref = _ref(rec, ci, kv)
        hits = scenario_hits(root / rec["junit"], root) if rec["source"] != "KVM" else kvm_scenario_hits(rec, root)
        for node, res in rec["nodes"].items():
            passed.setdefault(node, []).append({**ref, "outcome": res, "node": node, "scenario": hits.get(node)})
    _attempt_failures(inventories, d.get("records") or [], passed, root)
    _kvm_attempt_failures(kvm_inventories, d.get("records") or [], passed, root)
    if KVM_PRECONDITION_POLICY == "A" and kvm_inventories:
        why = kvm_precondition_allow_list()[1]
        if why:
            problems.append(f"{KVM_PRECONDITION_CR} KVM precondition allow-list refused ({why}): no failed KVM "
                            "execution is excluded (fail closed)")
    return passed, problems, candidate


def _ref(rec: dict, ci: dict, kv: dict | None = None) -> dict:
    kv = kv or {}
    return {"junit": rec["junit"], "junit_sha256": rec["sha256"], "commit": rec["commit"], "tree": rec["tree"],
            "source": rec["source"], "ci_run": rec.get("ci_run"),
            "ci": {k: ci[k] for k in ("run_id", "run_attempt", "shard", "artifact_id", "artifact_digest")} if ci
            else None,
            "kvm": {k: kv[k] for k in ("workflow", "run_id", "run_attempt", "job_id", "job_name", "runner_name",
                                       "runner_class", "artifact_id", "artifact_digest")} if kv else None,
            "verification": {"CI": CI_VERIFY_NOTE, "KVM": KVM_VERIFY_NOTE}.get(rec["source"],
                                                                               "LOCAL (builder-attested)")}


# --------------------------------------------------------------------------------------------- attempt inventory
def inventory_digest(inv: dict) -> str:
    """sha256 of the inventory's canonical content (everything but the digest itself)."""
    body = json.dumps({k: inv.get(k) for k in INVENTORY_KEYS}, sort_keys=True, separators=(",", ":"))
    return "sha256:" + hashlib.sha256(body.encode()).hexdigest()


def _exclusion(event, head_repo) -> str | None:
    """Why a listed run of the head SHA is not part of the candidate's attempt history (None: it is), else CIRefused
    for an event not known to test the head commit."""
    if head_repo != CI_REPO:
        return (f"{event} run of head repository {head_repo}: it does not test the head commit of {CI_REPO} "
                "(not evidence either way)")
    if event in MERGE_EVENTS:
        return (f"{event} run: it tests GitHub's merge commit of the pull request, not the head commit "
                "(not evidence either way)")
    if event not in HEAD_EVENTS:
        raise CIRefused(f"a run of event {event!r}: neither an event whose run tests the head commit {HEAD_EVENTS} "
                        f"nor a pull-request event {MERGE_EVENTS}")
    return None


def _inventory_problem(inv) -> str | None:
    """Why a recorded inventory (CI or KVM) is malformed or not this repository's workflow (None: well formed). Its
    content is the builder-writable copy of GitHub's answer: consistency only; verify-ci compares it with GitHub."""
    kind = "KVM" if isinstance(inv, dict) and inv.get("format") == KVM_INVENTORY_FORMAT else "CI"
    if not isinstance(inv, dict) or inv.get("format") not in (INVENTORY_FORMAT, KVM_INVENTORY_FORMAT):
        return f"a CI attempt inventory that is not {INVENTORY_FORMAT} (nor a KVM one, {KVM_INVENTORY_FORMAT})"
    allowed = [CI_WORKFLOW] if kind == "CI" else [kvm_workflow_path(w) for w in KVM_WORKFLOWS]
    if inv.get("repository") != CI_REPO or inv.get("workflow") not in allowed:
        return (f"a {kind} attempt inventory of {inv.get('repository')} {inv.get('workflow')}, not {CI_REPO} "
                f"{' / '.join(allowed)}")
    if not re.fullmatch(r"[0-9a-f]{40}", str(inv.get("head_sha"))) or not isinstance(inv.get("runs"), list):
        return f"a {kind} attempt inventory without a head SHA or a run list"
    if inv.get("digest") != inventory_digest(inv):
        return (f"the {kind} attempt inventory does not hash to its recorded digest (edited after "
                f"{'ingest-ci' if kind == 'CI' else 'ingest-kvm'})")
    jobs = "shards" if kind == "CI" else "jobs"
    for run in inv["runs"]:
        if not isinstance(run, dict) or not isinstance(run.get("run_id"), int) or not isinstance(run.get("attempts"), list):
            return f"a {kind} attempt inventory entry without run id or attempts"
        try:
            want = _exclusion(run.get("event"), run.get("head_repository"))
        except CIRefused as ex:
            return f"run {run['run_id']}: {ex}"
        if bool(run.get("excluded")) != bool(want):
            return (f"run {run['run_id']} ({run.get('event')} of {run.get('head_repository')}) is "
                    f"{'excluded' if run.get('excluded') else 'not excluded'}, but its event and head repository "
                    f"make it {'excluded' if want else 'part of the history (not excluded)'}")
        if run.get("excluded") and run["attempts"]:
            return f"excluded run {run['run_id']} carries attempts"
        for a in run["attempts"]:
            if not isinstance(a, dict) or not isinstance(a.get(jobs), list):
                return f"run {run['run_id']}: an attempt without its {'shard ' if kind == 'CI' else 'KVM '}jobs"
            why = _kvm_stage_problem(Path(inv["workflow"]).stem, run["run_id"], a) if kind == "KVM" else \
                _ci_stage_problem(run["run_id"], a)
            if why:
                return why
    return None


def _ci_stage_problem(rid, a: dict) -> str | None:
    """A recorded CI shard stage label that is not a CI stage, or CANCELLED that the recorded conclusion / steps do not
    give (an edited inventory; Y10). Only CANCELLED changes what an execution counts as; an entry without a stage
    (written before checkpoint 28) or labelled otherwise is a failure unless its conclusion is success, as before."""
    for sh in a["shards"]:
        if not isinstance(sh, dict):
            return f"run {rid} attempt {a.get('attempt')}: a shard job that is not an object"
        if "stage" in sh and (sh["stage"] not in CI_STAGES
                              or (sh["stage"] == "CANCELLED" and ci_stage(sh) != "CANCELLED")):
            return (f"run {rid} attempt {a.get('attempt')} shard {sh.get('shard')} job {sh.get('job_id')}: recorded "
                    f"stage {sh['stage']} is not what its conclusion and steps give ({ci_stage(sh)})")
    return None


def _kvm_stage_problem(wf: str, rid, a: dict) -> str | None:
    """A recorded KVM stage label that the recorded steps / conclusion do not give (an edited inventory)."""
    for j in a["jobs"]:
        if not isinstance(j, dict):
            return f"run {rid} attempt {a.get('attempt')}: a KVM job that is not an object"
        want = kvm_stage(wf, j)
        if (j.get("stage"), j.get("failed_step")) != want:
            return (f"run {rid} attempt {a.get('attempt')} job {j.get('job_id')}: recorded stage {j.get('stage')} "
                    f"({j.get('failed_step')}) is not what its steps give ({want[0]}, {want[1]})")
    want = kvm_attempt_stage(a.get("conclusion"), a["jobs"])
    if a.get("stage") != want:
        return f"run {rid} attempt {a.get('attempt')}: recorded attempt stage {a.get('stage')} is not {want}"
    return None


def _collect_inventories(d: dict, key: str, kind: str) -> tuple[dict, list[str]]:
    """(identity -> the recorded, well-formed inventory; why others were dropped). The identity is the head SHA (CI)
    or (workflow path, head SHA) (KVM); two inventories of one identity are both dropped."""
    out: dict = {}
    problems: list[str] = []
    dup: set = set()
    for inv in d.get(key) or []:
        why = _inventory_problem(inv)
        if not why and inv.get("format") != (INVENTORY_FORMAT if kind == "CI" else KVM_INVENTORY_FORMAT):
            why = f"not a {kind} attempt inventory (format {inv.get('format')})"
        label = (f"{kind} attempt inventory {str(inv.get('head_sha'))[:12]}"
                 + (f" {inv.get('workflow')}" if kind == "KVM" else "")) if isinstance(inv, dict) \
            else f"{kind} attempt inventory"
        if why:
            problems.append(f"{label}: {why}")
            continue
        ident = inv["head_sha"] if kind == "CI" else (inv["workflow"], inv["head_sha"])
        if ident in out or ident in dup:
            if ident in out:
                problems.append(f"{label}: two inventories for one {'head' if kind == 'CI' else 'workflow and head'}")
            out.pop(ident, None)
            dup.add(ident)
            continue
        out[ident] = inv
    return out, problems


def _inventories(d: dict, root: Path, candidate: str) -> tuple[dict[str, dict], list[str]]:
    """head SHA -> the recorded, well-formed CI attempt inventory of that head; and why others were dropped."""
    return _collect_inventories(d, "ci_inventories", "CI")


def _kvm_inventories(d: dict) -> tuple[dict[tuple[str, str], dict], list[str]]:
    """(KVM workflow path, head SHA) -> the recorded, well-formed KVM attempt inventory; and why others were dropped."""
    return _collect_inventories(d, "kvm_inventories", "KVM")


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
    shard index ran in the candidate's CI records (unattributed): never dropped. A job CANCELLED before its test step
    started (`ci_cancelled`: recorded stage and recorded steps agree) is not a failure (Y10)."""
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
            if sh.get("conclusion") == "success" or ci_cancelled(sh):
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
    """The test nodes a pytest run in a GitHub job log reports FAILED or ERROR (its short test summary). P0B-02: none when a line
    cannot be read in one way only: the failure is then of no named test, and counts for the whole shard."""
    out = set()
    for line in log.decode("utf-8", "replace").splitlines():
        m = FAILED_LINE.match(line.strip())
        if not m:
            continue
        node = FAILED_NODE.match(m.group(1))
        if node is None or "[" in node.group(1) and "] - " in m.group(1)[node.end():]:
            return []
        out.add(node.group(1))
    return sorted(out)


def _head_runs(workflow: str, head: str, fetch: Callable[[str], bytes]) -> list[tuple[dict, str | None]]:
    """(run, why excluded or None) for every run GitHub lists of CI_REPO's `workflow` for the exact head SHA (the
    workflow's runs filtered by head_sha, never what was uploaded), by run id. Refused (CIRefused) when the listing is
    incomplete, a listed run is of another repository, workflow or head, or of an event not known to test the head."""
    listing = _json(fetch, f"repos/{CI_REPO}/actions/workflows/{Path(workflow).name}/runs?head_sha={head}"
                           "&per_page=100")
    runs = listing.get("workflow_runs")
    if not isinstance(runs, list) or listing.get("total_count") != len(runs):
        raise CIRefused(f"head {head[:12]}: GitHub's {workflow} run list is incomplete (total_count "
                        f"{listing.get('total_count')}, listed {len(runs) if isinstance(runs, list) else None})")
    out = []
    for run in sorted(runs, key=lambda r: r.get("id") if isinstance(r, dict) and isinstance(r.get("id"), int) else -1):
        rid = run.get("id") if isinstance(run, dict) else None
        if not isinstance(rid, int):
            raise CIRefused(f"head {head[:12]}: a listed run without an id")
        if (run.get("repository") or {}).get("full_name") != CI_REPO:
            raise CIRefused(f"head {head[:12]}: listed run {rid} is of repository "
                            f"{(run.get('repository') or {}).get('full_name')}, not {CI_REPO}")
        if run.get("path") != workflow:
            raise CIRefused(f"head {head[:12]}: listed run {rid} is of workflow {run.get('path')}, not {workflow}")
        if run.get("head_sha") != head:
            raise CIRefused(f"head {head[:12]}: listed run {rid} is of head {str(run.get('head_sha'))[:12]}")
        try:
            why = _exclusion(run.get("event"), (run.get("head_repository") or {}).get("full_name"))
        except CIRefused as ex:
            raise CIRefused(f"head {head[:12]}: listed run {rid} ({workflow}): {ex}") from None
        out.append((run, why))
    return out


def _run_entry(run: dict, excluded: str | None, attempts: list) -> dict:
    return {"run_id": run["id"], "event": run.get("event"),
            "head_repository": (run.get("head_repository") or {}).get("full_name"),
            "run_attempt": run.get("run_attempt"), "conclusion": run.get("conclusion"), "excluded": excluded,
            "attempts": attempts}


def _attempt_jobs(rid: int, n: int, head: str, fetch: Callable[[str], bytes],
                  empty_ok: bool = False) -> tuple[dict, list[dict]]:
    """(attempt n of run rid as GitHub returns it, its job list), refused unless finished at the head and complete. An
    empty job list is a missing attempt record, unless `empty_ok` and the attempt did not succeed (a run that failed
    or was cancelled before any job started)."""
    ar = _json(fetch, f"repos/{CI_REPO}/actions/runs/{rid}/attempts/{n}")
    if ar.get("id") != rid or ar.get("run_attempt") != n or ar.get("head_sha") != head \
            or ar.get("status") != "completed":
        raise CIRefused(f"run {rid} attempt {n}: GitHub returned no finished attempt {n} of the run at {head[:12]}")
    listing = _json(fetch, f"repos/{CI_REPO}/actions/runs/{rid}/attempts/{n}/jobs?per_page=100")
    jobs = listing.get("jobs")
    if not isinstance(jobs, list) or ("total_count" in listing and listing["total_count"] != len(jobs)) \
            or (not jobs and not (empty_ok and ar.get("conclusion") not in (None, "success"))):
        raise CIRefused(f"run {rid} attempt {n}: its job list is missing or incomplete (a missing attempt)")
    for j in jobs:
        if not isinstance(j, dict):
            raise CIRefused(f"run {rid} attempt {n}: a job that is not an object")
    return ar, jobs


def _job_key(j: dict) -> tuple:
    """A job of an earlier attempt listed again by a re-run (same name, timestamps and conclusion: GitHub carries the
    successful jobs of the previous attempt into a re-run of the failed ones)."""
    return j.get("name"), j.get("started_at"), j.get("completed_at"), j.get("conclusion")


def _inventory(fmt: str, workflow: str, head: str, runs: list[dict]) -> dict:
    inv = {"format": fmt, "repository": CI_REPO, "workflow": workflow, "head_sha": head, "runs": runs}
    inv["digest"] = inventory_digest(inv)
    return inv


NO_RUNNER = {"id": 0, "name": ""}                       # what GitHub's job listing says of a job that waits for a machine


def _no_machine(j: dict) -> bool:
    """P0D-02: a job that was cancelled while it waited for a machine, as GitHub lists it: completed, cancelled, runner_id 0,
    no runner name, no step. GitHub keeps no log for it (HTTP 404), and nothing of it ran. An answer that leaves one of
    these fields out is not that (fail closed: its log is then asked for)."""
    return (j.get("status"), j.get("conclusion")) == ("completed", "cancelled") and j.get("steps") == [] \
        and type(j.get("runner_id")) is int and {"id": j["runner_id"], "name": j.get("runner_name")} == NO_RUNNER


def ci_stage(sh: dict) -> str:
    """Stage of one python-shard job execution of the CI attempt inventory (checkpoint 28, Y10; mirrors kvm_stage):
      SUCCESS    conclusion success
      CANCELLED  conclusion `cancelled` AND the job's GitHub step list (sh["steps"], as the authenticated job listing
                 returns it) shows the shard's tests never started: a well-formed list (objects with distinct int
                 numbers, str names and statuses), exactly one step named CI_TEST_STEP..., that one of THIS shard
                 ("... shard N/"), completed and `skipped`; every step before it completed and success / skipped /
                 cancelled (none failed); every step after it skipped, or GitHub's own post steps ("Complete job",
                 "Post Run ...") or the workflow's `if: always()` upload-artifact step (it uploads the report, runs no
                 test); or the job never got a machine (_no_machine): GitHub names no runner and lists no step for it
      FAILED     anything else, fail closed: any other conclusion (failure, timed_out, skipped, ...), the steps absent /
                 empty / malformed, the test step missing, renamed, of another shard or listed twice, a test step that
                 started (in progress, cancelled, failure, success), a failed step before it, a step run after it
    A CANCELLED execution is listed (inventory, ingest-ci, verify-ci, the checklist's execution summary), not a failure
    and not a pass; a FAILED one is a failed outcome of the nodes its log names (none named: of every node of the
    shard)."""
    c = sh.get("conclusion")
    if c == "success":
        return "SUCCESS"
    steps, k = sh.get("steps"), sh.get("shard")
    if c == "cancelled" and steps == [] and sh.get("runner") == NO_RUNNER:
        return "CANCELLED"                                  # P0D-02: cancelled in the queue, nothing ran
    if c != "cancelled" or not isinstance(steps, list) or not steps or type(k) is not int:
        return "FAILED"
    if any(not isinstance(x, dict) or type(x.get("number")) is not int or not isinstance(x.get("name"), str)
           or not isinstance(x.get("status"), str) for x in steps):
        return "FAILED"
    if len({x["number"] for x in steps}) != len(steps):
        return "FAILED"
    steps = sorted(steps, key=lambda x: x["number"])
    at = [i for i, x in enumerate(steps) if x["name"].startswith(CI_TEST_STEP)]
    if len(at) != 1:
        return "FAILED"                                     # the test step is not (exactly once) in the list
    test, before, after = steps[at[0]], steps[:at[0]], steps[at[0] + 1:]
    if not test["name"].startswith(f"{CI_TEST_STEP} {k}/") or test["status"] != "completed" \
            or test.get("conclusion") != "skipped":
        return "FAILED"                                     # another shard's step, or the tests started
    if any(x["status"] != "completed" or x.get("conclusion") not in ("success", "skipped", "cancelled")
           for x in before):
        return "FAILED"
    if any(x.get("conclusion") != "skipped" and not (x["name"] in KVM_POST_STEPS or x["name"].startswith("Post Run ")
                                                     or CI_UPLOAD_STEP.fullmatch(x["name"])) for x in after):
        return "FAILED"                                     # something ran after the test step
    return "CANCELLED"


def ci_cancelled(sh: dict) -> bool:
    """A recorded shard execution that counts as CANCELLED (not a failure): its recorded stage says so AND its recorded
    conclusion and steps give it (an entry without a stage, or with a stage its steps do not give, is a failure)."""
    return isinstance(sh, dict) and sh.get("stage") == "CANCELLED" and ci_stage(sh) == "CANCELLED"


def ci_cancelled_executions(inv: dict) -> list[dict]:
    """The CANCELLED shard executions of a CI attempt inventory (listed, not a failure, not a pass)."""
    return [{"run_id": run["run_id"], "attempt": a.get("attempt"), "shard": sh.get("shard"), "job_id": sh.get("job_id"),
             "conclusion": sh.get("conclusion"), "stage": "CANCELLED"}
            for run, a, sh in _executions(inv) if ci_cancelled(sh)]


def attempt_inventory(head: str, fetch: Callable[[str], bytes]) -> dict:
    """The candidate's CI attempt history as GitHub lists it (CP25-05): every run of CI_REPO's CI_WORKFLOW for the
    exact head SHA whose event tests the head commit (push, schedule, workflow_dispatch: `_head_runs`), every attempt
    1..run_attempt of each, each attempt's python-shard jobs (a job of an earlier attempt listed again by a re-run, same
    name and timestamps, is `carried_from` that attempt), and for every failed shard job that got a machine, the failing nodes its
    GitHub job log names, with its GitHub step list and stage (`ci_stage`, Y10). Refused (CIRefused) when the answer
    is incomplete (a truncated listing, an unfinished run, an attempt or a failed job's log that cannot be read) or not
    this repository's workflow. A pull-request run (GitHub's
    merge commit) or a run of another head repository is listed as excluded with the reason, never as evidence."""
    out = []
    for run, excluded in _head_runs(CI_WORKFLOW, head, fetch):
        rid = run["id"]
        if excluded:
            out.append(_run_entry(run, excluded, []))
            continue
        _check_run(run, rid)
        attempts, ran = [], {}
        for n in range(1, int(run["run_attempt"]) + 1):
            ar, jobs = _attempt_jobs(rid, n, head, fetch)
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
                carried = ran.get(_job_key(j))
                entry = {"shard": k, "job_id": j.get("id"), "job_name": j.get("name"), "conclusion": j.get("conclusion"),
                         "started_at": j.get("started_at"), "completed_at": j.get("completed_at"),
                         "carried_from": carried, "failed_nodes": None, "log_sha256": None}
                if carried is None and _no_machine(j):
                    entry.update(failed_nodes=[], steps=[], runner=dict(NO_RUNNER))
                    entry["stage"] = ci_stage(entry)
                elif carried is None and j.get("conclusion") != "success":
                    try:
                        log = fetch(f"repos/{CI_REPO}/actions/jobs/{j.get('id')}/logs")
                    except Exception as ex:   # noqa: BLE001 - an unreadable failure is a missing attempt record
                        raise CIRefused(f"run {rid} attempt {n}: the log of failed job {j.get('id')} cannot be read "
                                        f"({str(ex)[:200]}): its failing tests would be unknown") from None
                    entry.update(failed_nodes=failing_nodes(log), log_sha256=hashlib.sha256(log).hexdigest(),
                                 steps=_kvm_steps(j.get("steps")))
                    entry["stage"] = ci_stage(entry)       # Y10: from GitHub's step list; inside the digest
                shards[k] = entry
            for e in shards.values():
                if e["carried_from"] is None:
                    ran.setdefault((e["job_name"], e["started_at"], e["completed_at"], e["conclusion"]), n)
            attempts.append({"attempt": n, "conclusion": ar.get("conclusion"),
                             "shards": [shards[k] for k in sorted(shards)]})
        out.append(_run_entry(run, None, attempts))
    return _inventory(INVENTORY_FORMAT, CI_WORKFLOW, head, out)


def flaky_nodes(passed: dict[str, list[dict]]) -> dict[str, dict]:
    """node -> {failed: [attempt failures / failing records], passed: [passing CI/KVM records]} for every node that both
    failed and passed in the candidate's CI or KVM history (FLAKY)."""
    out = {}
    for node, recs in passed.items():
        bad = [r for r in recs if r.get("source") in ("CI", "KVM") and r.get("outcome") in ("failed", "error")]
        good = [r for r in recs if r.get("source") in ("CI", "KVM") and r.get("outcome") == "passed"]
        if bad and good:
            out[node] = {"failed": bad, "passed": good}
    return out


def _check_record(rec: dict, root: Path, candidate: str) -> str | None:
    if rec.get("source") == "KVM":
        return _check_kvm_offline(rec, root, candidate)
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
    elif rec.get("source") != "LOCAL" or rec.get("ci_run") or rec.get("ci") or rec.get("kvm") \
            or p.name.startswith(("ci-", "kvm-")):
        return "source is neither LOCAL (builder-attested) nor CI with its GitHub artifact binding"
    if outcomes(p, root) != rec.get("nodes"):
        return "recorded node outcomes do not match its junit (fabricated record)"
    return candidate_equivalent(rec["commit"], candidate, root)


def node_result(node: str, passed: dict[str, list[dict]], source: str | None = None) -> tuple[bool, list[dict]]:
    """Did every recorded run of the node (and of each of its parametrised instances) pass, and did at least one run?
    A failure in any valid record of the candidate outweighs a pass in another. With `source`, only records of that
    source (LOCAL, CI or KVM) are counted as runs; a failure of any source still outweighs."""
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
    """The report of an artifact zip: exactly [test-results-N.xml], or that and test-results-N.scenario-hits.json
    (which must agree with the report's scenario-hit records: CP25-03)."""
    want, side = f"test-results-{shard}.xml", f"test-results-{shard}.scenario-hits.json"
    try:
        with zipfile.ZipFile(io.BytesIO(z)) as zf:
            infos = zf.infolist()
            names = sorted(i.filename for i in infos)
            if names not in ([want], sorted([want, side])):
                raise CIRefused(f"artifact zip members {names[:5]} are not exactly [{want}] (and optionally {side})")
            if any(i.file_size > MAX_ARTIFACT for i in infos):
                raise CIRefused(f"an artifact member is larger than {MAX_ARTIFACT} bytes")
            xml = zf.read(want)
            if side in names:
                why = sidecar_problem(xml, zf.read(side))
                if why:
                    raise CIRefused(why)
            return xml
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
                                                if sh["carried_from"] is None and sh["conclusion"] != "success"
                                                and not ci_cancelled(sh)],
                          "cancelled_executions": ci_cancelled_executions(inv)}}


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
    """The reviewer's check: every CI and KVM record re-checked offline and against GitHub as it is now (run, job,
    runner, artifact id, name, digest, head_sha; with download, the artifact bytes against the stored zip)."""
    record_path = record_path or root / RECORD
    d = _read_record(record_path)
    candidate = git(root, "rev-parse", "HEAD") or ""
    problems: list[str] = []
    # the recorded KVM attempt inventory of every (KVM workflow, head) with KVM records is re-fetched from GitHub and
    # must be exactly GitHub's (a run or attempt missing from the record, an older copy or an edited one is a problem)
    kvm_inventories, kvm_inv_problems = _kvm_inventories(d)
    problems += kvm_inv_problems
    krecs = [r for r in d.get("records") or [] if r.get("source") == "KVM"]
    idents = {((r.get("kvm") or {}).get("workflow"), (r.get("kvm") or {}).get("head_sha")) for r in krecs
              if isinstance(r.get("kvm"), dict)}
    for wfp, head in sorted({i for i in idents if all(isinstance(x, str) for x in i)} | set(kvm_inventories)):
        wf = Path(wfp).stem
        mine = kvm_inventories.get((wfp, head))
        if mine is None or wf not in KVM_WORKFLOWS or kvm_workflow_path(wf) != wfp:
            problems.append(f"no KVM attempt inventory recorded for {wfp} at head {head[:12]} (run ingest-kvm again)")
            continue
        try:
            theirs = kvm_attempt_inventory(wf, head, fetch)
        except CIRefused as ex:
            problems.append(f"KVM attempt inventory {wf} {head[:12]}: GitHub's history cannot be read ({ex})")
            continue
        if theirs["digest"] != mine["digest"]:
            problems.append(f"KVM attempt inventory {wf} {head[:12]} differs from GitHub's: "
                            + "; ".join(_inventory_diff(mine, theirs))[:1500])
    for rec in krecs:
        why = _check_record(rec, root, candidate) or _kvm_not_covered(rec, kvm_inventories)
        if not why:
            try:
                _verify_kvm_online(rec, root, fetch, download)
            except CIRefused as ex:
                why = str(ex)
        if why:
            problems.append(f"{rec.get('junit')}: {why}")
    kvm = len(krecs)
    recs = [r for r in d.get("records") or [] if r.get("source") == "CI"]
    # CP25-05: the recorded attempt inventory of every head with CI records is re-fetched from GitHub and must be
    # exactly GitHub's (an attempt missing from the record, an older copy or an edited one is a problem)
    inventories, inv_problems = _inventories(d, root, candidate)
    problems += inv_problems
    heads = sorted({(r.get("ci") or {}).get("head_sha") for r in recs if (r.get("ci") or {}).get("head_sha")}
                   | set(inventories))
    cancelled: list[dict] = []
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
            continue
        # Y10: GitHub's own answer re-derived every stage (attempt_inventory -> ci_stage) and equals the record
        cancelled += [{"head_sha": head, **x} for x in ci_cancelled_executions(theirs)]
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
    if not recs and not krecs:
        problems.append(f"no CI or KVM record in {EVIDENCE_DIR}: nothing was verified")        # P0B-03
    out = {"checked": len(recs), "problems": problems}
    if cancelled:
        out["cancelled_executions"] = cancelled
    if kvm:
        out["checked_kvm"] = kvm
    return out


# --------------------------------------------------------------------------------------------- KVM evidence (GitHub)
# CP25-06: the KVM workflows run on the owner's self-hosted KVM runner (labels self-hosted, linux, kvm, asmh-free; the
# asmh-free label keeps them off the asmh-paid runner). Each uploads ONE artifact kvm-results-<workflow> (protected
# workflow patch cp26-kvm-evidence-upload.patch): provenance.json (`requirement_execution.py provenance`, written
# before the tests run) and the workflow's own reports. The cells a record holds are re-derived from those reports:
#   kvm-eval-trial       the pytest JUnit of tests/dev/kvm_*.py (node ids as in CI) + kvm:kvm-eval-trial:verdict
#                        (receipt kvm-eval-trial.json verdict KVM_EVAL_TRIAL_MICROVM_OK)
#   kvm-verify-executor  kvm:kvm-verify-executor:<selftest cell> (ok) + kvm:kvm-verify-executor:verdict
#                        (receipt microvm-selftest.json verdict MICROVM_VERIFICATION_EXECUTOR_OK)
#   kvm-role-sandbox     kvm:kvm-role-sandbox:<AT id> (summary.json acceptance_tests[AT].verdict PASS over all Z4
#                        roles; a partial run's cells are `skipped`) + kvm:kvm-role-sandbox:verdict (receipt summary.json)
#   kvm-pf01-reference   (CR-0034) kvm:kvm-pf01-reference:AT-NFR-PF-01 + kvm:kvm-pf01-reference:verdict, re-derived by
#                        pf01_cells from receipt pf01-reference.json (tools/pf01_reference.py: verdict PASS, the one
#                        test node, n 600, p95 < 50 ms, p99 < 250 ms, the controlled-load precondition held, host facts
#                        recorded, runner pmgarg) and its JUnit pf01-reference.xml (that node passed, nothing else);
#                        the job must have run on the runner named `runner_name` (GitHub's job listing)
KVM_WORKFLOWS: dict[str, dict] = {
    "kvm-eval-trial": {"job": "eval-trial", "junit": "kvm-eval-trial.xml",
                       "receipt": ("kvm-eval-trial.json", "KVM_EVAL_TRIAL_MICROVM_OK"),
                       "first_test_step": "Composed trial, agent runs and verification in microVMs (no model spend)",
                       "report_steps": ("Trial report", "KVM evidence artifact")},
    "kvm-verify-executor": {"job": "verify-executor", "junit": None,
                            "receipt": ("microvm-selftest.json", "MICROVM_VERIFICATION_EXECUTOR_OK"),
                            "first_test_step": "MicroVM verification executor selftest (in-guest cells)",
                            "report_steps": ("Executor reports", "KVM evidence artifact")},
    "kvm-role-sandbox": {"job": "role-sandbox", "junit": "kvm-role-sandbox.xml",
                         "receipt": ("role-sandbox/summary.json", "PASS"),
                         "first_test_step": "One microVM per Z4 role, role probe inside each (no model spend)",
                         "report_steps": ("Role sandbox report", "KVM evidence artifact")},
    "kvm-pf01-reference": {"job": "pf01-reference", "junit": "pf01-reference.xml",
                           "receipt": ("pf01-reference.json", "PASS"),
                           "first_test_step": "NFR-PF-01 load test on the reference host under controlled load "
                                              "(CR-0034; no model spend)",
                           "report_steps": ("PF-01 reference report", "KVM evidence artifact"),
                           "runner_name": "pmgarg"},
}
# CR-0034 (owner decision 2026-12-22 01:25:29 UTC, "Your runner pmgarg"): the NFR-PF-01 reference host is the runner
# pmgarg and the measurement is exactly PF01_NODE run there by tools/pf01_reference.py under its controlled-load
# precondition (1-minute load average at start <= PF01_LOAD_FACTOR x nproc; no other Runner.Worker, no firecracker /
# jailer; process table visible). The values below are CR-0034's; tests/dev/test_cp28_pf01_reference.py checks that
# tools/pf01_reference.py uses the same ones. GitHub-hosted CI results of PF01_NODE are regression signals only.
PF01_CR = "CR-0034"
PF01_FORMAT = "asmh-pf01-reference/1"
PF01_AT = "AT-NFR-PF-01"
PF01_NODE = ("tests/dev/test_at_policy_runtime.py::"
             "test_at_nfr_pf_01_concurrent_load_on_the_phase1_bundle_meets_p95_and_p99")
PF01_BOUNDS_MS = {"p95": 50.0, "p99": 250.0}
PF01_N = 600
PF01_LOAD_FACTOR = 0.5
PF01_HOST_FACTS = ("cpu_model", "nproc", "mem_total_kb", "os_release", "kernel", "python", "runner_name")
# CR-0031's allow-list covers exactly these workflows (its normative text names them); a failed execution of any other
# KVM workflow (kvm-pf01-reference included) is never excluded: it always counts against the workflow's cells.
KVM_PRECONDITION_WORKFLOWS = ("kvm-eval-trial", "kvm-verify-executor", "kvm-role-sandbox")
# Checkpoint 26 re-review (section 1, plan item 3): stage-specific KVM outcomes, from the step list of the job as the
# GitHub API returns it (the authenticated job listing that verify-ci re-fetches; the runner writes the steps of the
# protected workflow file). Per job execution (kvm_stage):
#   SUCCESS              conclusion success
#   CANCELLED            conclusion cancelled / skipped (listed, stated, not a failure, not a pass)
#   PRECONDITION_FAILED  any other conclusion, the step list well formed and holding the workflow's first test step
#                        (`first_test_step` above, the step that starts the KVM tests), a step BEFORE it failed and
#                        the first test step and every later step were skipped, except GitHub's own post steps and
#                        the workflow's `if: always()` report steps (`report_steps` above: they run after any failure
#                        once the "present" output is set and run no test; CR-0031) (e.g. the separation canary, host
#                        prerequisites, the pinned Firecracker fetch, the rootfs); an attempt that failed with no KVM
#                        job at all (its job never started)
#   TEST_FAILED          every other failure, fail closed: steps absent / empty / malformed, the test step missing
#                        (renamed), any test step that started, a failure only after the test step
# Every execution stays in the inventory with its stage and in the checklist. KVM_PRECONDITION_POLICY decides what a
# PRECONDITION_FAILED execution does to the cells:
#   "B"  (the semantics until CR-0031) any failed execution, PRECONDITION_FAILED included, is a failed outcome of every
#        cell of the workflow for that SHA: a same-SHA green run never makes the history clean;
#   "A"  (CR-0031, owner-approved 2026-12-21 11:07:47 UTC, "Exclude listed setup failures"; A guarded by the draft's
#        option C step allow-list) an execution is EXCLUDED - listed and stated in the inventory, the checklist and the
#        verdict request (stage, failed step, CR-0031), not a failed outcome of the cells - only when
#        kvm_precondition_exclusion shows, from its GitHub step list, exactly one failed step, that step one of the
#        CR-0031 allow-listed pre-test steps of THAT workflow, every earlier step successful, every test step skipped
#        and nothing after it run but the listed report steps and GitHub's post steps. Anything else still counts.
# The allow-list is the normative overlay beside the CR record (governance/change-requests/, a protected path), read
# only from this tool's own checkout, pinned here by sha256 and named with that digest in the APPROVED record
# CR-0031.md; it must agree with KVM_WORKFLOWS and the protected workflow files. Absent, empty, altered or not pinned:
# nothing is excluded (fail closed) and verify() states why. Any other policy value behaves as "B".
KVM_PRECONDITION_POLICY = "A"
KVM_PRECONDITION_CR = "CR-0031"
KVM_PRECONDITION_OVERLAY = ROOT / "governance/change-requests/CR-0031.kvm-precondition-steps.json"
KVM_PRECONDITION_RECORD = ROOT / "governance/change-requests/CR-0031.md"
KVM_PRECONDITION_OVERLAY_SHA256 = "3f08f9ef8a6a3552aafcb9ffc1b1cd2fb41e22e93be9178c4daac02fc5acb953"
KVM_OVERLAY_KEYS = ("cr", "title", "policy", "workflows")
KVM_OVERLAY_WF_KEYS = ("workflow", "job", "precondition_steps", "test_steps", "after_failure_steps")
KVM_STAGES = ("SUCCESS", "CANCELLED", "PRECONDITION_FAILED", "TEST_FAILED", "NOT_RUN")
KVM_STEP_FIELDS = ("number", "name", "status", "conclusion", "started_at", "completed_at")
KVM_POST_STEPS = ("Complete job",)      # GitHub's own post-job step (and `Post <action>` steps) run after a failure
KVM_LABELS = ("asmh-free", "kvm", "linux", "self-hosted")
KVM_RUNNER_CLASS = "self-hosted-kvm-asmh-free"
KVM_EVENTS = HEAD_EVENTS                         # a pull_request run tests GitHub's merge commit, never the candidate
HOSTED_RUNNER = ("GitHub Actions", "Hosted Agent")   # the runner name / group prefixes of a GitHub-hosted runner
KVM_PROVENANCE = "provenance.json"
KVM_TEST_PREFIX = "tests/dev/kvm_"                # pytest files only a KVM workflow runs (CI does not collect them)
# checkpoint 29 (cp29-Z06): the KVM workflow that runs each KVM-only pytest file (default: kvm-eval-trial)
KVM_TEST_WORKFLOW = {"tests/dev/kvm_role_sandbox_at.py": "kvm-role-sandbox"}


def kvm_test_workflow(node: str) -> str | None:
    """The KVM workflow whose JUnit report executes the KVM-only pytest node ``node`` (None: not a KVM test)."""
    if not str(node).startswith(KVM_TEST_PREFIX):
        return None
    return KVM_TEST_WORKFLOW.get(str(node).split("::", 1)[0], "kvm-eval-trial")
KVM_NODE = re.compile(r"kvm:(kvm-[a-z0-9-]+):([A-Za-z0-9][A-Za-z0-9_.:/-]{0,200})")
KVM_FIELDS = ("repository", "workflow", "workflow_name", "run_id", "run_attempt", "head_sha", "event", "job_id",
              "job_name", "job_conclusion", "runner_id", "runner_name", "runner_group_name", "runner_labels",
              "runner_class", "artifact_id", "artifact_name", "artifact_digest", "zip", "members", "receipts")
KVM_VERIFY_NOTE = "KVM (verify with tools/requirement_execution.py verify-ci)"
KVM_MAX_MEMBERS = 4000


class KVMRefused(CIRefused):
    """A KVM workflow run, artifact or record that is not REAL evidence of the candidate."""


def kvm_workflow_path(name: str) -> str:
    return f".github/workflows/{name}.yml"


def kvm_artifact_name(name: str) -> str:
    return f"kvm-results-{name}"


def kvm_node(node: str) -> tuple[str, str] | None:
    """(workflow, cell) of a map node `kvm:<workflow>:<cell>` naming a cell of a known KVM workflow, else None."""
    m = KVM_NODE.fullmatch(str(node))
    return (m.group(1), m.group(2)) if m and m.group(1) in KVM_WORKFLOWS else None


def kvm_hint(node: str) -> str:
    """How a KVM-only node gets its record (for the checklist's reasons)."""
    k = kvm_node(node)
    wfs = [k[0]] if k else [kvm_test_workflow(node)] if node.startswith(KVM_TEST_PREFIX) else sorted(KVM_WORKFLOWS)
    return (f"a passing KVM record of the candidate: a {' or '.join(kvm_workflow_path(w) for w in wfs)} run on the "
            f"self-hosted KVM runner that uploads {' / '.join(kvm_artifact_name(w) for w in wfs)}, ingested with "
            "`tools/requirement_execution.py ingest-kvm RUN_ID`")


def _kvm_zip_path(run_id, name) -> str:
    return f"{EVIDENCE_DIR}/kvm-{run_id}-{name}.zip"


def _kvm_runner_problem(j: dict) -> str | None:
    """None when the job ran on the self-hosted KVM runner class (all KVM labels, a self-hosted runner group and
    name), else why not. GitHub schedules a job only on a runner carrying every label of its runs-on."""
    labels = j.get("labels") if isinstance(j.get("labels"), list) else j.get("runner_labels")
    labels = set(labels) if isinstance(labels, list) else set()
    name, group = str(j.get("runner_name") or ""), str(j.get("runner_group_name") or "")
    if not set(KVM_LABELS) <= labels:
        return (f"runner labels {sorted(labels)} lack {sorted(set(KVM_LABELS) - labels)}: not the self-hosted KVM "
                "runner class (self-hosted, linux, kvm, asmh-free)")
    if not name or not group or any(x.startswith(h) for x in (name, group) for h in HOSTED_RUNNER):
        return f"runner {name!r} in group {group!r} is a GitHub-hosted runner (or unnamed), not the self-hosted KVM runner"
    if not isinstance(j.get("runner_id"), int):
        return "the job names no runner id"
    return None


def _check_kvm_run(run: dict, run_id: int) -> str:
    """The KVM workflow name of a finished run of pmgarg/asmh (else KVMRefused)."""
    if run.get("id") != run_id:
        raise KVMRefused(f"KVM run {run_id}: GitHub returned run {run.get('id')}")
    for k in ("repository", "head_repository"):
        name = (run.get(k) or {}).get("full_name")
        if name != CI_REPO:
            raise KVMRefused(f"KVM run {run_id}: {k.replace('_', ' ')} {name} is not the repository {CI_REPO}")
    wf = next((w for w in KVM_WORKFLOWS if kvm_workflow_path(w) == run.get("path")), None)
    if wf is None:
        raise KVMRefused(f"KVM run {run_id}: workflow {run.get('path')} is not a KVM workflow "
                         f"({', '.join(kvm_workflow_path(w) for w in KVM_WORKFLOWS)})")
    if run.get("status") != "completed":
        raise KVMRefused(f"KVM run {run_id} ({wf}): not finished (status {run.get('status')})")
    if run.get("event") not in KVM_EVENTS:
        raise KVMRefused(f"KVM run {run_id} ({wf}): event {run.get('event')} is not one of {KVM_EVENTS} (a "
                         "pull_request run tests a merge commit, never the candidate)")
    if not isinstance(run.get("run_attempt"), int) or not re.fullmatch(r"[0-9a-f]{40}", str(run.get("head_sha"))):
        raise KVMRefused(f"KVM run {run_id} ({wf}): no run attempt or head_sha")
    return wf


def kvm_attempt_inventory(wf: str, head: str, fetch: Callable[[str], bytes]) -> dict:
    """The candidate's attempt history of one KVM workflow as GitHub lists it (cold review of CP25-06, like the CI
    inventory): every run of the workflow for the exact head SHA (`_head_runs`: a pull-request run or a run of another
    head repository is listed as excluded), every attempt 1..run_attempt of each, and the workflow's KVM job in each
    attempt (its conclusion; a job listed again by a re-run is `carried_from` the attempt it ran in). Refused
    (KVMRefused) when the answer is incomplete (a truncated listing, an unfinished run, a missing attempt) or not this
    repository's workflow. Any failed execution makes the workflow's cells FLAKY (`_kvm_attempt_failures`); a cancelled
    or skipped job is listed and stated, not a failure."""
    path, name = kvm_workflow_path(wf), KVM_WORKFLOWS[wf]["job"]
    out = []
    try:
        for run, excluded in _head_runs(path, head, fetch):
            rid = run["id"]
            if excluded:
                out.append(_run_entry(run, excluded, []))
                continue
            if run.get("status") != "completed":
                raise CIRefused(f"run {rid} of the head is not finished (status {run.get('status')}): its outcome "
                                "is not known yet")
            if not isinstance(run.get("run_attempt"), int) or run["run_attempt"] < 1:
                raise CIRefused(f"run {rid}: no run attempt")
            attempts, ran = [], {}
            for n in range(1, run["run_attempt"] + 1):
                ar, jobs = _attempt_jobs(rid, n, head, fetch, empty_ok=True)
                mine = [j for j in jobs if j.get("name") == name]
                if len(mine) > 1:
                    raise CIRefused(f"run {rid} attempt {n}: {len(mine)} {name} jobs")
                entries = []
                for j in mine:
                    if j.get("run_id") != rid or j.get("head_sha") != head:
                        raise CIRefused(f"run {rid} attempt {n}: job {j.get('id')} is not a job of the run at "
                                        f"{head[:12]}")
                    e = {"job_id": j.get("id"), "job_name": j.get("name"), "conclusion": j.get("conclusion"),
                         "started_at": j.get("started_at"), "completed_at": j.get("completed_at"),
                         "carried_from": ran.get(_job_key(j)), "runner_name": j.get("runner_name"),
                         "steps": _kvm_steps(j.get("steps"))}
                    e["stage"], e["failed_step"] = kvm_stage(wf, e)
                    entries.append(e)
                for j, e in zip(mine, entries):
                    if e["carried_from"] is None:
                        ran.setdefault(_job_key(j), n)
                attempts.append({"attempt": n, "conclusion": ar.get("conclusion"), "jobs": entries,
                                 "stage": kvm_attempt_stage(ar.get("conclusion"), entries)})
            out.append(_run_entry(run, None, attempts))
    except KVMRefused:
        raise
    except CIRefused as ex:
        raise KVMRefused(f"{wf}: the KVM attempt history of head {head[:12]} cannot be read completely ({ex})") \
            from None
    return _inventory(KVM_INVENTORY_FORMAT, path, head, out)


def _kvm_steps(steps):
    """The job's steps as GitHub lists them (KVM_STEP_FIELDS of each, in step-number order); None when absent or not a
    list of objects (stage classification then fails closed)."""
    if not isinstance(steps, list) or not all(isinstance(x, dict) for x in steps):
        return None
    return [{k: x.get(k) for k in KVM_STEP_FIELDS} for x in steps]


def kvm_stage(wf: str, job: dict) -> tuple[str, str | None]:
    """(stage, the failed step's name or None) of one KVM job execution (see KVM_PRECONDITION_POLICY)."""
    c = job.get("conclusion")
    if c == "success":
        return "SUCCESS", None
    if c in KVM_NOT_FAILED:
        return "CANCELLED", None
    steps = job.get("steps")
    first = (KVM_WORKFLOWS.get(wf) or {}).get("first_test_step")
    if not first or not isinstance(steps, list) or not steps:
        return "TEST_FAILED", None
    if any(not isinstance(x, dict) or not isinstance(x.get("number"), int) or not isinstance(x.get("name"), str)
           for x in steps):
        return "TEST_FAILED", None
    steps = sorted(steps, key=lambda x: x["number"])
    if len({x["number"] for x in steps}) != len(steps):
        return "TEST_FAILED", None
    at = [i for i, x in enumerate(steps) if x["name"] == first]
    if len(at) != 1:
        return "TEST_FAILED", None                          # the test step is not (exactly once) in the list
    before, after = steps[:at[0]], steps[at[0]:]
    failed = [x for x in before if x.get("conclusion") not in ("success", "skipped")]
    if not failed:
        return "TEST_FAILED", next((x["name"] for x in after if x.get("conclusion") not in ("success", "skipped")),
                                   None)
    reports = (KVM_WORKFLOWS.get(wf) or {}).get("report_steps") or ()
    ran = [x for x in after if x.get("conclusion") != "skipped"
           and not (x["name"] in KVM_POST_STEPS or x["name"].startswith("Post ") or x["name"] in reports)]
    if ran:
        return "TEST_FAILED", failed[0]["name"]           # a test step (or a later step) ran after the failure
    return "PRECONDITION_FAILED", failed[0]["name"]


def kvm_attempt_stage(conclusion, jobs: list) -> str | None:
    """The stage of an attempt in which no KVM job ran (None when a job ran: the job carries its stage)."""
    if jobs:
        return None
    if conclusion == "success":
        return "NOT_RUN"
    if conclusion in KVM_NOT_FAILED:
        return "CANCELLED"
    return "PRECONDITION_FAILED"                            # failed before its KVM job started: no test step ran


def _names(x) -> bool:
    return isinstance(x, list) and bool(x) and all(isinstance(n, str) and n for n in x) and len(set(x)) == len(x)


def kvm_precondition_allow_list() -> tuple[dict | None, str | None]:
    """(the CR-0031 allow-list, None) when the overlay is exactly the approved one; (None, why) otherwise (nothing is
    then excluded). Trusted: the overlay and the record in governance/change-requests/ of THIS tool's checkout
    (protected path) and the pin KVM_PRECONDITION_OVERLAY_SHA256 of this file; all three must agree, and the lists must
    agree with KVM_WORKFLOWS and the protected workflow files (each pre-test step before the first test step)."""
    cr, pin = KVM_PRECONDITION_CR, KVM_PRECONDITION_OVERLAY_SHA256
    over, rec = Path(KVM_PRECONDITION_OVERLAY), Path(KVM_PRECONDITION_RECORD)
    for f in (over, rec):
        if f.is_symlink() or not f.is_file():
            return None, f"{f.name} is absent or not a regular file"
    data = over.read_bytes()
    got = hashlib.sha256(data).hexdigest()
    if got != pin:
        return None, (f"{over.name} has sha256 {got[:16]}, not the pinned {str(pin)[:16]} (altered, emptied, an older "
                      "or another copy)")
    text = rec.read_text(encoding="utf-8", errors="replace")
    head = (text.splitlines() or [""])[0]
    if not head.startswith(f"# {cr} ") or "(APPROVED)" not in head:
        return None, f"{rec.name} is not the APPROVED {cr} record"
    if pin not in text:
        return None, f"{rec.name} does not name the overlay digest {str(pin)[:16]}"
    try:
        d = json.loads(data.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None, f"{over.name} is not JSON"
    if not isinstance(d, dict) or set(d) != set(KVM_OVERLAY_KEYS) or d.get("cr") != cr or d.get("policy") != "A" \
            or not isinstance(d.get("workflows"), dict) or set(d["workflows"]) != set(KVM_PRECONDITION_WORKFLOWS) \
            or not set(KVM_PRECONDITION_WORKFLOWS) <= set(KVM_WORKFLOWS):
        return None, f"{over.name} is not the {cr} allow-list of every {cr} KVM workflow"
    for wf, spec in d["workflows"].items():
        ws = KVM_WORKFLOWS[wf]
        if not isinstance(spec, dict) or set(spec) != set(KVM_OVERLAY_WF_KEYS) \
                or spec["workflow"] != kvm_workflow_path(wf) or spec["job"] != ws["job"] \
                or not all(_names(spec[k]) for k in KVM_OVERLAY_WF_KEYS[2:]):
            return None, f"{over.name}: the entry of {wf} is malformed"
        pre, tests, after = spec["precondition_steps"], spec["test_steps"], spec["after_failure_steps"]
        listed = pre + tests + after
        if len(set(listed)) != len(listed) or tests[0] != ws["first_test_step"] \
                or after != list(ws.get("report_steps") or ()):
            return None, f"{over.name}: the lists of {wf} disagree with KVM_WORKFLOWS (or overlap)"
        missing = [n for n in listed if f"`{n}`" not in text]
        if missing:
            return None, f"{rec.name} does not name {wf} step {missing[0]!r}"
        wpath = ROOT / kvm_workflow_path(wf)
        if wpath.is_symlink() or not wpath.is_file():
            return None, f"{kvm_workflow_path(wf)} is absent"
        named = re.findall(r"(?m)^\s+- name: (.+?)\s*$", wpath.read_text(encoding="utf-8", errors="replace"))
        if any(named.count(n) != 1 for n in listed):
            return None, f"{over.name}: a listed {wf} step is not exactly once a step of {kvm_workflow_path(wf)}"
        at = [named.index(n) for n in listed]
        if at != sorted(at) or max(at[:len(pre)]) >= named.index(tests[0]):
            return None, (f"{over.name}: the {wf} steps are not in the workflow's order, or a listed pre-test step is "
                          "not before the first test step")
    return d, None


def _kvm_exclusion(wf: str, j: dict | None, allow: dict | None, why: str | None) -> tuple[dict | None, str]:
    """(the CR-0031 exclusion of one failed KVM job execution, "") or (None, why it counts against the cells)."""
    cr = KVM_PRECONDITION_CR
    if KVM_PRECONDITION_POLICY != "A":
        return None, f"policy {KVM_PRECONDITION_POLICY}"
    if allow is None:
        return None, f"{cr} allow-list refused: {why}"
    if j is None:
        return None, f"no KVM job ran: no failed step to show it was an allow-listed {cr} pre-test step"
    spec = allow["workflows"].get(wf)
    stage, failed = kvm_stage(wf, j)
    if spec is None or j.get("conclusion") != "failure" or stage != "PRECONDITION_FAILED":
        return None, f"{stage} ({j.get('conclusion')}): not a pre-test failure {cr} excludes"
    if failed not in spec["precondition_steps"]:
        return None, f"step '{failed}' is not an allow-listed {cr} pre-test step of {wf}"
    steps = sorted(j["steps"], key=lambda x: x["number"])        # well formed: kvm_stage checked it
    if any(x.get("status") != "completed" or x.get("conclusion") not in ("success", "failure", "skipped")
           for x in steps):
        return None, f"a step is not completed with success, failure or skipped (inconsistent step list; {cr})"
    names = [x["name"] for x in steps]
    listed = spec["precondition_steps"] + spec["test_steps"] + spec["after_failure_steps"]
    if any(names.count(n) != 1 for n in listed):
        return None, f"the step list does not hold every {cr}-listed step of {wf} exactly once (renamed or missing)"
    at = [names.index(n) for n in listed]
    if at != sorted(at):
        return None, f"the {cr}-listed steps of {wf} are out of order in the step list"
    bad = [i for i, x in enumerate(steps) if x["conclusion"] == "failure"]
    if len(bad) != 1 or names[bad[0]] != failed:
        return None, f"{len(bad)} failed steps (not exactly the one allow-listed step; {cr})"
    if any(x["conclusion"] != "success" for x in steps[:bad[0]]):
        return None, f"a step before '{failed}' did not succeed ({cr})"
    if any(steps[names.index(n)]["conclusion"] != "skipped" for n in spec["test_steps"]):
        return None, f"a test step of {wf} started ({cr})"
    for x in steps[bad[0] + 1:]:
        if x["conclusion"] != "skipped" and not (x["name"] in spec["after_failure_steps"]
                                                 or x["name"] in KVM_POST_STEPS or x["name"].startswith("Post ")):
            return None, f"step '{x['name']}' ran after the failure ({cr})"
    return {"cr": cr, "policy": "A", "stage": stage, "failed_step": failed,
            "allow_list_sha256": "sha256:" + KVM_PRECONDITION_OVERLAY_SHA256}, ""


def kvm_precondition_exclusion(wf: str, a: dict | None, j: dict | None) -> dict | None:
    """The CR-0031 exclusion of one failed KVM execution (attempt `a`, job entry `j`; None: an attempt with no job,
    never excluded), or None when it counts against the workflow's cells."""
    allow, why = kvm_precondition_allow_list() if KVM_PRECONDITION_POLICY == "A" else (None, None)
    return _kvm_exclusion(wf, j, allow, why)[0]


def kvm_precondition_decision(wf: str, a: dict | None, j: dict | None) -> tuple[dict | None, str]:
    """(CR-0031 exclusion, "") or (None, why a failed execution counts against the cells); for the checklist."""
    allow, why = kvm_precondition_allow_list() if KVM_PRECONDITION_POLICY == "A" else (None, None)
    return _kvm_exclusion(wf, j, allow, why)


def kvm_counts_against_cells(wf: str, a: dict, j: dict | None) -> bool:
    """Whether a KVM execution is a failed outcome of the workflow's cells: it failed and CR-0031 does not exclude
    it."""
    out = kvm_outcome(j.get("conclusion")) if j is not None else \
        ("not run" if a.get("conclusion") == "success" else kvm_outcome(a.get("conclusion")))
    return out == "failed" and kvm_precondition_exclusion(wf, a, j) is None


def kvm_outcome(conclusion) -> str:
    """passed (success) | cancelled (cancelled or skipped: listed, not a failure, not a pass) | failed (any other)."""
    return "passed" if conclusion == "success" else "cancelled" if conclusion in KVM_NOT_FAILED else "failed"


def _kvm_executions(inv: dict):
    """(run, attempt, job entry or None, outcome) of every KVM job execution an inventory lists: a job that ran in its
    attempt (carried ones excluded); an attempt with no job at all stands for itself (a run that failed or was
    cancelled before the job started; `not run` when it nevertheless succeeded)."""
    for run in inv.get("runs") or []:
        if run.get("excluded"):
            continue
        for a in run.get("attempts") or []:
            jobs = a.get("jobs") or []
            for j in jobs:
                if j.get("carried_from") is None:
                    yield run, a, j, kvm_outcome(j.get("conclusion"))
            if not jobs:
                yield run, a, None, "not run" if a.get("conclusion") == "success" else kvm_outcome(a.get("conclusion"))


def _kvm_execution_stage(wf: str, a: dict, j: dict | None) -> str:
    """The stage of an execution, recomputed from the recorded steps (never the recorded label: _inventory_problem
    refuses an inventory whose labels differ)."""
    return kvm_stage(wf, j)[0] if j is not None else (kvm_attempt_stage(a.get("conclusion"), []) or "NOT_RUN")


def _kvm_not_covered(rec: dict, inventories: dict[tuple[str, str], dict]) -> str | None:
    b = rec.get("kvm") or {}
    inv = inventories.get((b.get("workflow"), b.get("head_sha")))
    if inv is None:
        return (f"no KVM attempt inventory for {b.get('workflow')} at head {str(b.get('head_sha'))[:12]} (ingest-kvm "
                "records the candidate's whole attempt history of the workflow; without it a pass cannot be shown to "
                "be the only outcome)")
    for run, a, j, out in _kvm_executions(inv):
        if j is not None and (run["run_id"], a.get("attempt"), j.get("job_id")) == \
                (b.get("run_id"), b.get("run_attempt"), b.get("job_id")):
            return None if out == "passed" else \
                f"the KVM attempt inventory lists job {b.get('job_id')} as {j.get('conclusion')}, not success"
    return (f"not an execution listed in the KVM attempt inventory (run {b.get('run_id')} attempt "
            f"{b.get('run_attempt')} job {b.get('job_id')})")


def _kvm_failed_executions(inventories: dict[tuple[str, str], dict], records: list, root: Path):
    """(workflow, workflow path, head, cells, run, attempt, job or None, stage, failed step, CR-0031 exclusion or None,
    why it counts) of every failed execution in a candidate-equivalent KVM attempt inventory. The cells are those its
    KVM records of the head name, and the workflow's verdict cell."""
    candidate = git(root, "rev-parse", "HEAD") or ""
    allow, why = kvm_precondition_allow_list() if KVM_PRECONDITION_POLICY == "A" else (None, None)
    for (wfp, head), inv in inventories.items():
        if kvm_candidate_equivalent(head, candidate, root, wfp):
            continue
        wf = Path(wfp).stem
        cells = {f"kvm:{wf}:verdict"}
        for r in records:
            if not isinstance(r, dict):
                continue
            kv = r.get("kvm")
            if r.get("source") == "KVM" and isinstance(kv, dict) and kv.get("workflow") == wfp \
                    and kv.get("head_sha") == head and isinstance(r.get("nodes"), dict):
                cells |= set(r["nodes"])
        for run, a, j, out in _kvm_executions(inv):
            if out != "failed":
                continue
            stage = _kvm_execution_stage(wf, a, j)
            excl, counts_why = _kvm_exclusion(wf, j, allow, why)
            yield wf, wfp, head, cells, run, a, j, stage, (kvm_stage(wf, j)[1] if j else None), excl, counts_why


def _kvm_attempt_failures(inventories: dict[tuple[str, str], dict], records: list, passed: dict[str, list[dict]],
                          root: Path) -> None:
    """Every failed execution in a candidate-equivalent KVM attempt inventory is a failed outcome of every cell of that
    workflow (the cells its KVM records of the head name, and its verdict cell): a passing re-run or another passing
    run never hides it (FLAKY); except a CR-0031 exclusion (listed in the inventory, the checklist and the verdict
    request; kvm_precondition_exclusions)."""
    for wf, wfp, head, cells, run, a, j, stage, failed_step, excl, why in \
            _kvm_failed_executions(inventories, records, root):
        if excl:
            continue                       # CR-0031: a listed pre-test failure, listed, not a cell failure
        tree = git(root, "rev-parse", f"{head}^{{tree}}") or ""
        j = j or {}
        conclusion = j.get("conclusion") if j else a.get("conclusion")
        ref = {"junit": f"{EVIDENCE_DIR}/kvm-{run['run_id']}-a{a.get('attempt')}-{wf}.attempt", "junit_sha256": "",
               "commit": head, "tree": tree, "source": "KVM", "ci_run": _run_url(run["run_id"], a.get("attempt")),
               "ci": None,
               "kvm": {"workflow": wfp, "workflow_name": wf, "run_id": run["run_id"], "run_attempt": a.get("attempt"),
                       "job_id": j.get("job_id"), "job_name": j.get("job_name"), "runner_name": j.get("runner_name"),
                       "runner_class": None, "artifact_id": None, "artifact_digest": None},
               "verification": KVM_VERIFY_NOTE, "outcome": "failed",
               "attempt_failure": {"workflow": wf, "run_id": run["run_id"], "attempt": a.get("attempt"),
                                   "job_id": j.get("job_id"), "conclusion": conclusion, "stage": stage,
                                   "failed_step": failed_step, "policy": KVM_PRECONDITION_POLICY,
                                   "counted_because": why}}
        for c in sorted(cells):
            passed.setdefault(c, []).append(dict(ref))


def kvm_precondition_exclusions(root: Path = ROOT, record_path: Path | None = None) -> list[dict]:
    """Every CR-0031-excluded KVM execution of the candidate's recorded (well-formed, candidate-equivalent) KVM attempt
    inventories, with the cells it would have failed: listed in the verdict request and the checklist."""
    record_path = record_path or root / RECORD
    try:
        d = json.loads(record_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if not isinstance(d, dict) or d.get("format") != FORMAT:
        return []
    out = []
    for wf, wfp, head, cells, run, a, j, stage, step, excl, _ in \
            _kvm_failed_executions(_kvm_inventories(d)[0], d.get("records") or [], root):
        if excl:
            out.append({"workflow": wfp, "head_sha": head, "run_id": run["run_id"], "run_attempt": a.get("attempt"),
                        "job_id": (j or {}).get("job_id"), "job_name": (j or {}).get("job_name"),
                        "conclusion": (j or {}).get("conclusion"), **excl, "cells": sorted(cells)})
    return out


def _store_kvm_inventory(d: dict, inv: dict) -> None:
    d["kvm_inventories"] = [i for i in d.get("kvm_inventories") or [] if not isinstance(i, dict)
                            or (i.get("workflow"), i.get("head_sha")) != (inv["workflow"], inv["head_sha"])] + [inv]


def _kvm_members(z: bytes) -> dict[str, bytes]:
    try:
        with zipfile.ZipFile(io.BytesIO(z)) as zf:
            infos = [i for i in zf.infolist() if not i.is_dir()]
            names = [i.filename for i in infos]
            if len(infos) > KVM_MAX_MEMBERS or sum(i.file_size for i in infos) > MAX_ARTIFACT:
                raise KVMRefused(f"artifact holds more than {KVM_MAX_MEMBERS} members or {MAX_ARTIFACT} bytes")
            bad = [n for n in names if n.startswith("/") or "\\" in n or ".." in n.split("/")]
            if bad or len(set(names)) != len(names):
                raise KVMRefused(f"artifact member names {bad[:3] or 'duplicated'} are not plain relative paths")
            return {i.filename: zf.read(i) for i in infos}
    except (zipfile.BadZipFile, OSError, EOFError) as ex:
        raise KVMRefused(f"artifact zip unreadable ({ex})") from None


def _json_member(members: dict[str, bytes], name: str, wf: str) -> dict:
    if name not in members:
        raise KVMRefused(f"{wf}: the artifact has no member {name} (missing member {name})")
    try:
        d = json.loads(members[name])
    except ValueError:
        raise KVMRefused(f"{wf}: member {name} is not a JSON report") from None
    if not isinstance(d, dict):
        raise KVMRefused(f"{wf}: member {name} is not a JSON report object")
    return d


def kvm_cells(wf: str, members: dict[str, bytes], head: str, root: Path = ROOT) -> tuple[dict[str, str], dict]:
    """(node -> passed | failed | skipped | error, receipts) re-derived from a KVM artifact's own reports (see the
    table above); KVMRefused when a report is missing, empty, of another commit or names no cell."""
    spec = KVM_WORKFLOWS[wf]
    rname, want = spec["receipt"]
    rec = _json_member(members, rname, wf)
    if rec.get("verdict") != want:
        raise KVMRefused(f"{wf}: receipt {rname} verdict {rec.get('verdict')!r} is not {want!r}")
    if rec.get("commit") not in (None, head):
        raise KVMRefused(f"{wf}: receipt {rname} names commit {str(rec.get('commit'))[:12]}, not the run's head_sha")
    receipts = {rname: {"sha256": hashlib.sha256(members[rname]).hexdigest(), "verdict": rec.get("verdict")}}
    cells: dict[str, str] = {}
    verdict = "passed"
    if wf == "kvm-eval-trial":
        if spec["junit"] not in members:
            raise KVMRefused(f"{wf}: the artifact has no member {spec['junit']} (missing member {spec['junit']})")
        try:
            got = _outcomes(ET.fromstring(members[spec["junit"]]), root)
        except ET.ParseError:
            raise KVMRefused(f"{wf}: member {spec['junit']} is not a JUnit report") from None
        cells = {n: v for n, v in got.items() if kvm_test_workflow(n) == wf}
        if not cells:
            raise KVMRefused(f"{wf}: the JUnit report names no test of {KVM_TEST_PREFIX}*.py")
    elif wf == "kvm-verify-executor":
        cs = rec.get("cells")
        if not isinstance(cs, dict) or not cs:
            raise KVMRefused(f"{wf}: receipt {rname} names no cell")
        for name, v in cs.items():
            node = f"kvm:{wf}:{name}"
            if not kvm_node(node) or name == "verdict":
                raise KVMRefused(f"{wf}: cell name {name!r} is not a plain cell name")
            cells[node] = "passed" if isinstance(v, dict) and v.get("ok") is True else "failed"
    elif wf == "kvm-role-sandbox":
        ats = rec.get("acceptance_tests")
        if not isinstance(ats, dict) or not ats:
            raise KVMRefused(f"{wf}: receipt {rname} names no acceptance test")
        full = str(rec.get("acceptance_tests_scope") or "").startswith("all Z4 roles")
        for at, v in ats.items():
            if not re.fullmatch(r"AT-(?:FR|NFR)-[A-Z]+-[0-9]+[a-z]?", str(at)):
                raise KVMRefused(f"{wf}: acceptance test id {at!r} is malformed")
            ok = isinstance(v, dict) and v.get("verdict") == "PASS"
            cells[f"kvm:{wf}:{at}"] = ("passed" if ok else "failed") if full else "skipped"
        verdict = "passed" if full else "skipped"
        # checkpoint 29 (cp29-Z06): the job's per-AT assertions (tests/dev/kvm_role_sandbox_at.py), when reported
        if spec["junit"] in members:
            try:
                got = _outcomes(ET.fromstring(members[spec["junit"]]), root)
            except ET.ParseError:
                raise KVMRefused(f"{wf}: member {spec['junit']} is not a JUnit report") from None
            mine = {n: v for n, v in got.items() if kvm_test_workflow(n) == wf}
            if not mine:
                raise KVMRefused(f"{wf}: the JUnit report names no test of this workflow")
            cells.update(mine if full else {n: "skipped" for n in mine})
    elif wf == "kvm-pf01-reference":
        cells = pf01_cells(wf, rec, members, head, root)
    else:
        raise KVMRefused(f"{wf}: no cell derivation for this KVM workflow")
    cells[f"kvm:{wf}:verdict"] = verdict
    return dict(sorted(cells.items())), receipts


def _num(x) -> bool:
    return isinstance(x, (int, float)) and not isinstance(x, bool) and x == x and x not in (float("inf"),
                                                                                           float("-inf"))


def pf01_cells(wf: str, rec: dict, members: dict[str, bytes], head: str, root: Path = ROOT) -> dict[str, str]:
    """CR-0034: the cell kvm:kvm-pf01-reference:AT-NFR-PF-01 (passed) re-derived from the receipt and the JUnit report
    of tools/pf01_reference.py; KVMRefused (nothing recorded) unless every condition of the CR holds: the receipt is
    of this commit and PF01_NODE, the controlled-load precondition held (no refusal, no contention found, the start
    load within PF01_LOAD_FACTOR x nproc), every host fact recorded and the runner the reference runner, n == 600,
    p95 < 50 ms and p99 < 250 ms, and the JUnit report holds exactly PF01_NODE, passed."""
    spec = KVM_WORKFLOWS[wf]
    tag = f"{wf} ({PF01_CR})"
    if rec.get("format") != PF01_FORMAT or rec.get("cr") != PF01_CR or rec.get("commit") != head:
        raise KVMRefused(f"{tag}: the receipt is not a {PF01_FORMAT} receipt of the run's head_sha")
    if rec.get("test_node") != PF01_NODE:
        raise KVMRefused(f"{tag}: the receipt measures {rec.get('test_node')!r}, not {PF01_NODE}")
    host = rec.get("host")
    if not isinstance(host, dict) or any(host.get(k) in (None, "", {}) for k in PF01_HOST_FACTS):
        raise KVMRefused(f"{tag}: the receipt does not record every host fact ({', '.join(PF01_HOST_FACTS)})")
    if host.get("runner_name") != spec["runner_name"] or rec.get("reference_runner") != spec["runner_name"]:
        raise KVMRefused(f"{tag}: measured on runner {host.get('runner_name')!r}, not the reference host "
                         f"{spec['runner_name']!r}")
    nproc, load, ctl = host.get("nproc"), rec.get("load_before"), rec.get("controlled_load")
    if not isinstance(nproc, int) or isinstance(nproc, bool) or nproc < 1 or not isinstance(load, dict) \
            or not _num(load.get("load1")) or not isinstance(ctl, dict):
        raise KVMRefused(f"{tag}: the receipt does not record the start load and CPU count")
    if ctl.get("load_factor") != PF01_LOAD_FACTOR or ctl.get("refusals") != [] or ctl.get("contention_found") != [] \
            or load["load1"] > PF01_LOAD_FACTOR * nproc:
        raise KVMRefused(f"{tag}: the host was not under controlled load (1-minute load {load.get('load1')} with "
                         f"{nproc} CPUs, limit {PF01_LOAD_FACTOR} x nproc; refusals {ctl.get('refusals')}, contention "
                         f"{ctl.get('contention_found')})")
    if rec.get("bounds_ms") != PF01_BOUNDS_MS or rec.get("n") != PF01_N or not all(
            _num(rec.get(k)) for k in ("p50", "p95", "p99")):
        raise KVMRefused(f"{tag}: the receipt does not hold {PF01_N} decisions with p50/p95/p99 and the bounds "
                         f"{PF01_BOUNDS_MS}")
    if not (rec["p95"] < PF01_BOUNDS_MS["p95"] and rec["p99"] < PF01_BOUNDS_MS["p99"]) or rec.get("pytest_rc") != 0 \
            or rec.get("junit_outcome") != "passed":
        raise KVMRefused(f"{tag}: p95 {rec['p95']} ms / p99 {rec['p99']} ms (pytest {rec.get('pytest_rc')}, "
                         f"{rec.get('junit_outcome')}) do not meet the bounds; the receipt verdict PASS is not its own")
    if spec["junit"] not in members:
        raise KVMRefused(f"{tag}: the artifact has no member {spec['junit']} (missing member {spec['junit']})")
    try:
        el = ET.fromstring(members[spec["junit"]])
    except ET.ParseError:
        raise KVMRefused(f"{tag}: member {spec['junit']} is not a JUnit report") from None
    got = _outcomes(el, root)
    if got != {PF01_NODE: "passed"} or len(list(el.iter("testcase"))) != 1:
        raise KVMRefused(f"{tag}: the JUnit report holds {dict(list(got.items())[:3])}, not exactly {PF01_NODE} passed")
    return {f"kvm:{wf}:{PF01_AT}": "passed"}


def kvm_reference_runner_problem(wf: str, runner_name) -> str | None:
    """CR-0034: a workflow bound to one named runner (KVM_WORKFLOWS `runner_name`) counts only from that runner."""
    want = (KVM_WORKFLOWS.get(wf) or {}).get("runner_name")
    if want and runner_name != want:
        return f"the job ran on runner {runner_name!r}, not the {wf} reference host {want!r} ({PF01_CR})"
    return None


def _kvm_provenance(members: dict[str, bytes], wf: str, b: dict, tree_of_commit: str | None) -> dict:
    prov = _json_member(members, KVM_PROVENANCE, wf)
    if not all(isinstance(v, str) for v in prov.values()):
        raise KVMRefused(f"{wf}: {KVM_PROVENANCE} is not the provenance requirement_execution.py writes")
    why = _check_embedded(prov, b, tree_of_commit)
    if not why and prov.get("asmh.github_workflow") != wf:
        why = f"the provenance names workflow {prov.get('asmh.github_workflow')!r}, not {wf!r}"
    if why:
        raise KVMRefused(f"{wf}: {KVM_PROVENANCE}: {why}")
    return prov


def ingest_kvm(run_id: int | str, root: Path = ROOT, record_path: Path | None = None,
               fetch: Callable[[str], bytes] | None = None, candidate: str | None = None) -> dict:
    """Download and record the kvm-results artifact of one KVM workflow run of the candidate (CP25-06; see the
    module docstring). Any refusal raises KVMRefused and stores nothing."""
    fetch = fetch or gh_api
    run_id = int(run_id)
    candidate = candidate or git(root, "rev-parse", "HEAD") or ""
    run = _json(fetch, f"repos/{CI_REPO}/actions/runs/{run_id}")
    wf = _check_kvm_run(run, run_id)
    spec, head, attempt = KVM_WORKFLOWS[wf], run["head_sha"], run["run_attempt"]
    tag = f"KVM run {run_id} ({wf})"
    why = (kvm_candidate_equivalent(head, candidate, root, kvm_workflow_path(wf)) if candidate
           else "no candidate commit")
    if why:
        raise KVMRefused(f"{tag}: head_sha {head[:12]} is not the candidate {candidate[:12]} ({why})")
    jobs = _json(fetch, f"repos/{CI_REPO}/actions/runs/{run_id}/attempts/{attempt}/jobs?per_page=100").get("jobs") or []
    mine = [j for j in jobs if j.get("name") == spec["job"]]
    if len(mine) != 1:
        raise KVMRefused(f"{tag}: {len(mine)} {spec['job']} jobs in attempt {attempt} (want exactly one; jobs "
                         f"{[j.get('name') for j in jobs][:5]})")
    j = mine[0]
    record_path = record_path or root / RECORD
    if j.get("conclusion") != "success":
        # the run's outcome is part of the candidate's history whatever it contributes: its inventory is recorded (a
        # failed attempt makes the workflow's cells FLAKY unless CR-0031 excludes it), no evidence record is
        inv = _kvm_listed_history(wf, head, run_id, attempt, fetch, tag)
        d = _read_record(record_path)
        _store_kvm_inventory(d, inv)
        _write_record(record_path, d)
        raise KVMRefused(f"{tag}: job {j.get('name')} concluded {j.get('conclusion')} (only a successful KVM job "
                         f"is evidence); its outcome is recorded in the KVM attempt inventory of {wf} "
                         f"({kvm_outcome(j.get('conclusion'))})")
    if j.get("run_id") != run_id or j.get("head_sha") != head or j.get("run_attempt") != attempt:
        raise KVMRefused(f"{tag}: job {j.get('id')} is not a job of run {run_id} attempt {attempt} at {head[:12]}")
    rwhy = _kvm_runner_problem(j) or kvm_reference_runner_problem(wf, j.get("runner_name"))
    if rwhy:
        raise KVMRefused(f"{tag}: {rwhy}")
    arts = _json(fetch, f"repos/{CI_REPO}/actions/runs/{run_id}/artifacts?per_page=100").get("artifacts") or []
    aname = kvm_artifact_name(wf)
    named = [a for a in arts if a.get("name") == aname]
    if not named:
        raise KVMRefused(f"{tag}: no artifact {aname} (the workflow uploads no KVM result; protected patch "
                         "cp26-kvm-evidence-upload.patch adds it): BLOCKED KVM until it exists")
    if len(named) != 1:
        raise KVMRefused(f"{tag}: {len(named)} artifacts named {aname} (a re-run: which attempt produced which is "
                         "not shown; want exactly one)")
    a = _json(fetch, f"repos/{CI_REPO}/actions/artifacts/{named[0].get('id')}")
    wr = a.get("workflow_run") or {}
    if a.get("name") != aname or a.get("id") != named[0].get("id"):
        raise KVMRefused(f"{tag}: artifact {named[0].get('id')} is not {aname}")
    if wr.get("id") != run_id or wr.get("head_sha") != head or wr.get("repository_id") != run["repository"].get("id"):
        raise KVMRefused(f"{tag}: artifact {a.get('id')} does not belong to KVM run {run_id} of {CI_REPO} at "
                         f"{head[:12]}")
    if a.get("expired"):
        raise KVMRefused(f"{tag}: artifact {a['id']} has expired")
    digest = a.get("digest")
    if not isinstance(digest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise KVMRefused(f"{tag}: artifact {a['id']}: GitHub reports no sha256 digest ({digest!r})")
    try:
        z = fetch(f"repos/{CI_REPO}/actions/artifacts/{a['id']}/zip")
    except CIRefused:
        raise
    except Exception as ex:   # noqa: BLE001
        raise KVMRefused(f"{tag}: artifact {a['id']}: download failed ({ex})") from None
    if len(z) > MAX_ARTIFACT:
        raise KVMRefused(f"{tag}: artifact {a['id']} is larger than {MAX_ARTIFACT} bytes")
    zsha = hashlib.sha256(z).hexdigest()
    if zsha != digest[7:]:
        raise KVMRefused(f"{tag}: artifact {a['id']}: zip SHA-256 {zsha[:16]} differs from the digest GitHub reports "
                         f"{digest[7:23]}")
    try:
        members = _kvm_members(z)
        tree = git(root, "rev-parse", f"{head}^{{tree}}")
        prov = _kvm_provenance(members, wf, {"head_sha": head, "run_id": run_id, "run_attempt": attempt}, tree)
        cells, receipts = kvm_cells(wf, members, head, root)
    except KVMRefused as ex:
        raise KVMRefused(f"{tag}: {ex}") from None
    zip_rel = _kvm_zip_path(run_id, wf)
    b = {"repository": CI_REPO, "workflow": kvm_workflow_path(wf), "workflow_name": wf, "run_id": run_id,
         "run_attempt": attempt, "head_sha": head, "event": run["event"], "job_id": j["id"], "job_name": j["name"],
         "job_conclusion": j["conclusion"], "runner_id": j["runner_id"], "runner_name": j["runner_name"],
         "runner_group_name": j["runner_group_name"], "runner_labels": sorted(j["labels"]),
         "runner_class": KVM_RUNNER_CLASS, "artifact_id": a["id"], "artifact_name": aname, "artifact_digest": digest,
         "zip": zip_rel, "members": {n: hashlib.sha256(d).hexdigest() for n, d in sorted(members.items())},
         "receipts": receipts}
    rec = {"junit": zip_rel, "sha256": zsha, "source": "KVM", "ci_run": _run_url(run_id, attempt), "commit": head,
           "tree": prov["asmh.tree"], "dirty": False,
           "github": {k[5:]: v for k, v in prov.items() if k.startswith("asmh.github_")}, "nodes": cells, "kvm": b}
    # the candidate's whole attempt history of this workflow, read last (nothing is stored when it is incomplete)
    inv = _kvm_listed_history(wf, head, run_id, attempt, fetch, tag)
    cover = _kvm_not_covered(rec, {(inv["workflow"], head): inv})
    if cover:
        raise KVMRefused(f"{tag}: {cover}")
    p = root / zip_rel
    p.parent.mkdir(parents=True, exist_ok=True)
    if p.is_symlink() or p.exists():
        p.unlink()                                          # never write through a planted symlink
    p.write_bytes(z)
    d = _read_record(record_path)
    d["records"] = [r for r in d.get("records") or [] if r.get("junit") != zip_rel] + [rec]
    _store_kvm_inventory(d, inv)
    _write_record(record_path, d)
    return {"run_id": run_id, "workflow": wf, "run_attempt": attempt, "head_sha": head, "recorded": rec,
            "inventory": {"digest": inv["digest"], "runs": [r["run_id"] for r in inv["runs"]],
                          "executions": [{"run_id": r["run_id"], "attempt": a["attempt"],
                                          "job_id": (j or {}).get("job_id"), "outcome": o,
                                          "stage": _kvm_execution_stage(wf, a, j),
                                          "excluded": (kvm_precondition_exclusion(wf, a, j) or {}).get("cr")
                                          if o == "failed" else None}
                                         for r, a, j, o in _kvm_executions(inv)]}}


def _kvm_listed_history(wf: str, head: str, run_id: int, attempt: int, fetch: Callable[[str], bytes],
                        tag: str) -> dict:
    """The workflow's KVM attempt inventory for the head, in which the ingested run must be listed, not excluded, at
    the attempt GitHub reports for it."""
    inv = kvm_attempt_inventory(wf, head, fetch)
    entry = next((r for r in inv["runs"] if r["run_id"] == run_id), None)
    if entry is None:
        raise KVMRefused(f"{tag}: not listed by GitHub among the {kvm_workflow_path(wf)} runs of head {head[:12]}")
    if entry["excluded"]:
        raise KVMRefused(f"{tag}: {entry['excluded']}")
    if entry["run_attempt"] != attempt:
        raise KVMRefused(f"{tag}: GitHub lists attempt {entry['run_attempt']}, the run says {attempt}")
    return inv


def _check_kvm_offline(rec: dict, root: Path, candidate: str) -> str | None:
    """A KVM record re-checked without the network: its binding, the runner class, the stored zip against the
    recorded artifact digest, every member digest, the provenance, the re-derived cells and receipts. A consistent
    forgery of zip and record together is only caught by verify_ci (GitHub's digest)."""
    b = rec.get("kvm")
    if not isinstance(b, dict) or any(b.get(k) in (None, "") for k in KVM_FIELDS):
        return "a KVM record without its GitHub run/job/artifact binding (only ingest-kvm writes KVM records)"
    wf = b["workflow_name"]
    if wf not in KVM_WORKFLOWS or b["workflow"] != kvm_workflow_path(wf) or b["repository"] != CI_REPO:
        return f"a KVM record of {b['repository']} {b['workflow']}, not a KVM workflow of {CI_REPO}"
    spec = KVM_WORKFLOWS[wf]
    if b["job_name"] != spec["job"] or b["job_conclusion"] != "success":
        return f"the KVM job {b['job_name']} concluded {b['job_conclusion']} (only a successful {spec['job']} counts)"
    if b["event"] not in KVM_EVENTS:
        return f"a KVM record of a {b['event']} run"
    if b["runner_class"] != KVM_RUNNER_CLASS:
        return f"runner class {b['runner_class']} is not {KVM_RUNNER_CLASS}"
    why = _kvm_runner_problem(b) or kvm_reference_runner_problem(wf, b["runner_name"])
    if why:
        return why
    zip_rel = _kvm_zip_path(b["run_id"], wf)
    if rec.get("junit") != zip_rel or b["zip"] != zip_rel or b["artifact_name"] != kvm_artifact_name(wf):
        return f"a KVM artifact is stored as {zip_rel} (found {rec.get('junit')}, {b['zip']}, {b['artifact_name']})"
    if rec.get("ci_run") != _run_url(b["run_id"], b["run_attempt"]):
        return "the recorded run URL is not the recorded run id and attempt"
    if b["head_sha"] != rec.get("commit") or b["artifact_digest"] != "sha256:" + str(rec.get("sha256")):
        return "the KVM binding (head_sha, artifact digest) differs from the record"
    zp = root / zip_rel
    try:
        _evidence_file(zp, root)
    except ValueError as ex:
        return f"the artifact zip is absent or not a regular file in the evidence directory ({ex})"
    z = zp.read_bytes()
    if hashlib.sha256(z).hexdigest() != b["artifact_digest"][7:]:
        return "the stored zip does not hash to the recorded artifact digest"
    try:
        members = _kvm_members(z)
        if {n: hashlib.sha256(d).hexdigest() for n, d in members.items()} != b["members"]:
            return "the stored zip's members differ from the recorded member digests"
        tree = git(root, "rev-parse", f"{b['head_sha']}^{{tree}}")
        prov = _kvm_provenance(members, wf, b, tree)
        cells, receipts = kvm_cells(wf, members, b["head_sha"], root)
    except KVMRefused as ex:
        return str(ex)
    if prov["asmh.tree"] != rec.get("tree") or rec.get("dirty"):
        return "the recorded tree differs from the artifact's provenance"
    if cells != rec.get("nodes") or receipts != b["receipts"]:
        return "recorded KVM cells or receipts do not match the artifact's reports (fabricated record)"
    return kvm_candidate_equivalent(rec["commit"], candidate, root, kvm_workflow_path(wf))


def _verify_kvm_online(rec: dict, root: Path, fetch: Callable[[str], bytes], download: bool) -> None:
    b = rec["kvm"]
    run = _json(fetch, f"repos/{CI_REPO}/actions/runs/{b['run_id']}")
    if _check_kvm_run(run, b["run_id"]) != b["workflow_name"] or run["head_sha"] != b["head_sha"]:
        raise KVMRefused(f"run {b['run_id']} on GitHub is not the recorded {b['workflow_name']} run at "
                         f"{b['head_sha'][:12]} (head_sha {run['head_sha'][:12]})")
    jobs = _json(fetch, f"repos/{CI_REPO}/actions/runs/{b['run_id']}/attempts/{b['run_attempt']}/jobs"
                        "?per_page=100").get("jobs") or []
    j = next((x for x in jobs if x.get("id") == b["job_id"]), None)
    if j is None or j.get("name") != b["job_name"] or j.get("conclusion") != "success":
        raise KVMRefused(f"job {b['job_id']} is not a successful {b['job_name']} of the recorded attempt")
    why = _kvm_runner_problem(j) or kvm_reference_runner_problem(b["workflow_name"], j.get("runner_name"))
    if why or sorted(j.get("labels") or []) != b["runner_labels"] or j.get("runner_name") != b["runner_name"]:
        raise KVMRefused(f"job {b['job_id']} ran on another runner than recorded ({why or j.get('runner_name')})")
    a = _json(fetch, f"repos/{CI_REPO}/actions/artifacts/{b['artifact_id']}")
    wr = a.get("workflow_run") or {}
    if a.get("id") != b["artifact_id"] or a.get("name") != b["artifact_name"]:
        raise KVMRefused(f"artifact {b['artifact_id']} is not {b['artifact_name']}")
    if a.get("digest") != b["artifact_digest"]:
        raise KVMRefused(f"artifact digest on GitHub {a.get('digest')} differs from the recorded {b['artifact_digest']}")
    if wr.get("id") != b["run_id"] or wr.get("head_sha") != b["head_sha"]:
        raise KVMRefused("the artifact's run or head_sha on GitHub differs from the record")
    if a.get("expired"):
        raise KVMRefused(f"artifact {b['artifact_id']} has expired on GitHub (it can no longer be re-verified)")
    if download:
        try:
            z = fetch(f"repos/{CI_REPO}/actions/artifacts/{b['artifact_id']}/zip")
        except Exception as ex:   # noqa: BLE001
            raise KVMRefused(f"download failed ({ex})") from None
        if hashlib.sha256(z).hexdigest() != b["artifact_digest"][7:] or z != (root / b["zip"]).read_bytes():
            raise KVMRefused("the downloaded artifact differs from the recorded digest or the stored zip")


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
              basetemp: str | None = None, failed: list[str] | None = None) -> list[dict]:
    """Run the mapped nodes on the committed, clean candidate; one JUnit report per batch of test files. `failed` receives a
    line for every batch that did not pass or wrote no report."""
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
        junit.unlink(missing_ok=True)              # P0B-04: never the report of an earlier run
        code = subprocess.run(args + sel, cwd=root).returncode
        if code and failed is not None:
            failed.append(f"batch {i // batch}: pytest ended with {code}")
        if not junit.is_file():
            print(f"batch {i // batch}: no junit written", flush=True)
            if failed is not None and not code:
                failed.append(f"batch {i // batch}: no report")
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
    k = sub.add_parser("ingest-kvm", help="download and record the kvm-results artifact of a KVM workflow run")
    k.add_argument("run_id", type=int)
    k.add_argument("--candidate", default=None, help="candidate commit (default HEAD)")
    pv = sub.add_parser("provenance", help="write the provenance of the checkout (a KVM workflow step, before tests)")
    pv.add_argument("--out", type=Path, required=True)
    v = sub.add_parser("verify-ci", help="re-check every CI and KVM record against GitHub (the reviewer's check)")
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
    if a.cmd == "ingest-kvm":
        try:
            out = ingest_kvm(a.run_id, ROOT, candidate=a.candidate, fetch=gh_api)
        except CIRefused as ex:
            print(json.dumps({"run_id": a.run_id, "refused": str(ex)}, indent=1))
            return 1
        out["recorded"] = {k: v for k, v in out["recorded"].items() if k != "nodes"} | {
            "nodes": out["recorded"]["nodes"]}
        print(json.dumps(out, indent=1))
        return 0
    if a.cmd == "provenance":
        a.out.parent.mkdir(parents=True, exist_ok=True)
        a.out.write_text(json.dumps(provenance(ROOT), indent=1, sort_keys=True) + "\n", encoding="utf-8")
        return 0
    if a.cmd == "verify-ci":
        out = verify_ci(ROOT, download=a.download, fetch=gh_api)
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
    failed: list[str] = []
    recs = run_local(nodes, ROOT, a.files_per_batch, basetemp=a.basetemp, failed=failed)
    print(json.dumps([{k: v for k, v in x.items() if k != "nodes"} for x in recs], indent=1))
    for line in failed:
        print(f"FAILED {line}", file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
