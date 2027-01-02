"""Checkpoint 23 review CP23-01: the phase 1 requirement checklist must not confuse an AT mention with proof.

Every test builds a small, real repository (git, a frozen RTM / AT catalogue / backlog, a traceability register, test
files, an explicit mapping, JUnit execution records and change requests) and points tools/requirement_checklist.py at
it. BUILDER_VALIDATED (CP25; DONE additionally needs the signed independent verdict, test_cp25_requirement_semantics.py): an explicitly mapped test function, executed and passed on the exact candidate commit/tree, at the
level the AT requires, with a positive and a negative case and a builder verdict. Everything else fails closed with a
reason. Reviewer's synthetic checks: X (ready story + absent story), Y (ready story + unrelated test + globally
mentioned AT), Z (incomplete S1.15.2 + draft-only deferral)."""
from __future__ import annotations

import copy
import csv
import json
import os
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import requirement_checklist as RC  # noqa: E402

RTM_HEAD = ["req_id", "requirement", "priority", "mc", "phase", "v1_anchors", "hld", "lld", "contracts", "stories",
            "research", "verification", "test_id", "audit_finding", "code", "evidence", "status"]
REQS = [  # id, clause, mc, stories, method
    ("FR-XX-01", "The plane shall refuse a direct state write and commit a valid proposal.", "Yes", "S1.1.1", "Test"),
    ("FR-XX-02", "The plane shall record every decision.", "No", "S1.1.2", "Test"),
    ("FR-XX-03", "The harness shall re-measure the baselines under the full controls.", "No", "S1.15.2", "Test"),
    ("FR-XX-04", "The trace overhead shall stay below ten percent across the eval suite.", "No", "S1.1.2", "Analysis"),
]
PASS = {"FR-XX-01": "A direct write is denied and logged; a valid Proposal is committed.",
        "FR-XX-02": "Every decision has an event.", "FR-XX-03": "Baselines 1 to 3 are re-measured.",
        "FR-XX-04": "Measured overhead below 10% on the eval suite."}
TEST_FILE = '''"""Header naming AT-FR-XX-02 and AT-FR-XX-03 (a file header proves nothing)."""
from asmh.plane import ControlPlane


def test_at_fr_xx_01_valid_proposal_is_committed():
    """Proves AT-FR-XX-01 (composed): a valid proposal is committed."""
    plane = ControlPlane()
    assert plane.commit("valid") == "committed"  # AT-FR-XX-01: POSITIVE valid-proposal-committed


def test_at_fr_xx_01_direct_write_is_refused():
    """Proves AT-FR-XX-01 (composed): a direct write is denied and logged."""
    plane = ControlPlane()
    assert plane.write("direct") == "denied"  # AT-FR-XX-01: NEGATIVE direct-write-denied


def test_unrelated_helper_behaviour():
    # AT-FR-XX-02 is mentioned in this comment only
    assert 1 + 1 == 2


def test_overhead_formula_component():
    """Proves AT-FR-XX-04 (component): the overhead calculation of a constructed trace."""
    assert round(len(ControlPlane().commit("trace")) / 100, 2) < 0.1  # AT-FR-XX-04: POSITIVE overhead-below-ten-percent
'''
# CP25 (CP24-01): the synthetic production composition root the COMPOSED tests above use
PLANE = "class ControlPlane:\n    def commit(self, p):\n        return 'committed'\n\n    def write(self, w):\n        return 'denied'\n"


def _git(root: Path, *a: str) -> str:
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t",
           "GIT_COMMITTER_EMAIL": "t@t"}
    return subprocess.run(["git", "-C", str(root), *a], check=True, capture_output=True, text=True,
                          env=env).stdout.strip()


def _write_rtm(root: Path, reqs) -> None:
    p = root / "design/baseline/07-rtm.csv"
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, RTM_HEAD)
        w.writeheader()
        for rid, clause, mc, stories, method in reqs:
            w.writerow({"req_id": rid, "requirement": clause, "priority": "Must", "mc": mc, "phase": "1",
                        "stories": stories, "verification": method, "test_id": "AT-" + rid})
    cat = ["| Test | MC | Phase | Stories | Method | Pass condition |", "|---|---|---|---|---|---|"]
    cat += [f"| AT-{rid} | {mc} | 1 | {stories} | {method} | {PASS.get(rid, 'x')} |" for rid, _c, mc, stories, method in reqs]
    (root / "design/baseline/09-acceptance-tests.md").write_text("\n".join(cat) + "\n", encoding="utf-8")


def _node(fn: str, level: str = "COMPOSED", basis: str = "REFERENCES_AT", **kw) -> dict:
    return {"id": f"tests/dev/test_x.py::{fn}", "basis": basis, "level": level, **kw}


def _ev(node: str, scenario: str | None, case: str | None = None) -> dict:
    """CP25 (CP24-01): a positive/negative case names the test node AND its marked assertion (scenario)."""
    return {"node": node, "scenario": scenario, "case": case}


def _at(rid: str, method: str = "Test", nodes=(), pos=(), neg=(), req="COMPOSED", prov=None, verdict="PROVES",
        **kw) -> dict:
    kind = {"Test": "TEST", "Analysis": "ANALYSIS"}[method]
    return {"id": "AT-" + rid, "method": method, "pass_condition": PASS[rid], "evidence_kind": kind,
            "required_level": req, "provided_level": prov, "nodes": list(nodes),
            "positive": list(pos), "negative": list(neg), "artefacts": [], "code_paths": ["asmh/x.py", "asmh/plane.py"],
            "builder_verdict": verdict, "verdict_reason": "read the test against the pass condition" if verdict != "UNREVIEWED" else "",
            "independent_verdict": None, "limitations": [], "blocked_on": None, **kw}


def good_map() -> dict:
    p = "tests/dev/test_x.py::test_at_fr_xx_01_valid_proposal_is_committed"
    n = "tests/dev/test_x.py::test_at_fr_xx_01_direct_write_is_refused"
    rows = [
        {"requirement": "FR-XX-01", "clause": REQS[0][1], "mandatory": True, "stories": ["S1.1.1"],
         "acceptance_tests": [_at("FR-XX-01", nodes=[_node(p.split("::")[1]), _node(n.split("::")[1])],
                                  pos=[_ev(p, "valid-proposal-committed")], neg=[_ev(n, "direct-write-denied")],
                                  prov="COMPOSED")], "deferral": None},
        {"requirement": "FR-XX-02", "clause": REQS[1][1], "mandatory": False, "stories": ["S1.1.2"],
         "acceptance_tests": [_at("FR-XX-02", verdict="UNREVIEWED")], "deferral": None},
        {"requirement": "FR-XX-03", "clause": REQS[2][1], "mandatory": False, "stories": ["S1.15.2"],
         "acceptance_tests": [_at("FR-XX-03", verdict="UNREVIEWED")], "deferral": None},
        {"requirement": "FR-XX-04", "clause": REQS[3][1], "mandatory": False, "stories": ["S1.1.2"],
         "acceptance_tests": [_at("FR-XX-04", method="Analysis", req="REAL", prov="COMPONENT",
                                  nodes=[_node("test_overhead_formula_component", level="COMPONENT")],
                                  pos=[_ev("tests/dev/test_x.py::test_overhead_formula_component",
                                           "overhead-below-ten-percent")], neg=[])],
         "deferral": None},
    ]
    return {"format": "asmh-requirement-map/2", "version": 1, "phase": "1", "rows": rows,
            "composition_roots": ["asmh.plane:ControlPlane"]}


class Repo:
    def __init__(self, root: Path, monkeypatch):
        self.root, self.mp = root, monkeypatch
        root.mkdir(parents=True, exist_ok=True)
        _git(root, "init", "-q")
        _write_rtm(root, REQS)
        (root / "design/baseline/tools/source-data").mkdir(parents=True)
        (root / "design/baseline/tools/source-data/backlog.yaml").write_text(
            "phases:\n- phase: 1\n  epics:\n  - id: E1.1\n    stories:\n    - id: S1.1.1\n    - id: S1.1.2\n"
            "  - id: E1.15\n    stories:\n    - id: S1.15.2\n", encoding="utf-8")
        (root / "asmh").mkdir()
        (root / "asmh/x.py").write_text("X = 1\n", encoding="utf-8")
        (root / "asmh/plane.py").write_text(PLANE, encoding="utf-8")
        (root / "tests/dev").mkdir(parents=True)
        (root / "tests/dev/test_x.py").write_text(TEST_FILE, encoding="utf-8")
        integ = root / "candidates/integration"
        integ.mkdir(parents=True)
        ready = {"class": "CANDIDATE_READY", "evidence_readiness": "COMPOSED_EVIDENCED", "implementation": ["asmh/x.py"],
                 "tests": ["tests/dev/test_x.py::test_unrelated_helper_behaviour"], "class_reasons": []}
        self.register = {"rows": [{"story": "S1.1.1", **ready}, {"story": "S1.1.2", **ready},
                                  {"story": "S1.15.2", "class": "INCOMPLETE", "evidence_readiness": "COMPONENT_ONLY",
                                   "implementation": ["asmh/x.py"], "tests": ["t"], "class_reasons": ["ledger status IN_PROGRESS"]}]}
        (integ / "phase1-traceability-register.json").write_text(json.dumps(self.register), encoding="utf-8")
        (integ / "phase1-requirement-open.json").write_text(json.dumps({"rows": {}}), encoding="utf-8")
        (root / "governance/change-requests").mkdir(parents=True)
        self.write_map(good_map())
        for name, rel in (("ROOT", ""), ("RTM", "design/baseline/07-rtm.csv"),
                          ("REGISTER", "candidates/integration/phase1-traceability-register.json"),
                          ("OPEN", "candidates/integration/phase1-requirement-open.json"),
                          ("MAP", "candidates/integration/phase1-requirement-map.json"),
                          ("EXECUTION", "candidates/integration/phase1-requirement-execution.json"),
                          ("CR_DIR", "governance/change-requests"),
                          ("REVIEWER_REGISTER", "governance/reviewers/register.json"),
                          ("AT_CATALOGUE", "design/baseline/09-acceptance-tests.md"),
                          ("BACKLOG", "design/baseline/tools/source-data/backlog.yaml")):
            monkeypatch.setattr(RC, name, root / rel if rel else root, raising=False)
        self.commit("candidate")

    def write_map(self, m: dict) -> None:
        (self.root / "candidates/integration/phase1-requirement-map.json").write_text(json.dumps(m), encoding="utf-8")

    def commit(self, msg: str) -> str:
        _git(self.root, "add", "-A")
        _git(self.root, "commit", "-q", "-m", msg, "--allow-empty")
        return _git(self.root, "rev-parse", "HEAD")

    _run = 1000

    def hit_record(self, fn: str, f: str = "tests/dev/test_x.py") -> dict:
        """CP26 (CP25-03): the scenario-hit record tests/dev/scenario_hits.py writes for a node of tests/dev/test_x.py
        whose marked assertions all executed and which, when it composes the map's root, called it. The real recorder
        runs in tests/dev/test_cp26_requirement_evidence.py::test_real_recorder_positive_control_and_runtime_only_dead_branch."""
        import hashlib
        import requirement_map as M
        node = f"{f}::" + fn
        base = node.split("[", 1)[0]
        funcs = M.test_functions(self.root)
        marks = M.assertions_of(base, funcs, self.root)[0] if base in funcs else {}
        roots = M.load(self.root / "candidates/integration/phase1-requirement-map.json").get("composition_roots") or []
        called = base in funcs and M.composes_production(base, funcs, self.root, roots)[0]
        return {"format": "asmh-scenario-hits/1", "node": node, "tracer": "sys.monitoring",
                "lines": sorted([f, ln, [f"{a}: {w} {sc}"]] for (a, w, sc), lns in marks.items() for ln in lns),
                "roots": sorted(r for r in roots if isinstance(r, str)) if called else [],
                "files": {f: hashlib.sha256((self.root / f).read_bytes()).hexdigest()}}

    def junit(self, outcomes: dict[str, str], name: str | None = None, provenance: bool = True,
              commit: str | None = None, hits: bool = True) -> Path:
        """A pytest-shaped JUnit report of the given functions of tests/dev/test_x.py, with the provenance that
        tools/run_tests.py embeds (commit, tree, dirty) and (hits) each node's scenario-hit record (CP26). Unnamed, it
        is written where ingest-ci stores the report of shard 0 of a new CI run (ci-<run>-0.xml), so that `ingest`
        below records this very file (CP24)."""
        if name is None:
            Repo._run += 1
            name = f"ci-{Repo._run}-0.xml"
        suite = ET.Element("testsuite", name="pytest", tests=str(len(outcomes)))
        if provenance:
            c = commit or _git(self.root, "rev-parse", "HEAD")
            props = ET.SubElement(suite, "properties")
            for k, v in (("asmh.commit", c), ("asmh.tree", _git(self.root, "rev-parse", c + "^{tree}")),
                         ("asmh.dirty", "false")):
                ET.SubElement(props, "property", name=k, value=v)
        for fn, out in outcomes.items():
            tc = ET.SubElement(suite, "testcase", classname="tests.dev.test_x", name=fn, time="0.1")
            if hits:
                ET.SubElement(ET.SubElement(tc, "properties"), "property", name="asmh.scenario_hits",
                              value=json.dumps(self.hit_record(fn), sort_keys=True))
            if out == "failed":
                ET.SubElement(tc, "failure", message="boom")
            elif out == "skipped":
                ET.SubElement(tc, "skipped", message="skip")
        d = self.root / "candidates/integration/phase1-execution"
        d.mkdir(parents=True, exist_ok=True)
        p = d / name
        ET.ElementTree(suite).write(p, encoding="utf-8")
        return p

    def ingest(self, p: Path) -> dict:
        """CP24: only CI records validate, so the report is recorded the way CI evidence is: served as artifact
        test-results-0 of a GitHub Actions run (tests/dev/cp24_ci_fake.FakeGitHub, with the GITHUB_* values
        tools/run_tests.py embeds in CI) and ingested by requirement_execution.ingest_ci for the commit the report
        names. A shard refusal is raised (as ValueError)."""
        import re as _re
        import requirement_execution as RE
        from tests.dev.cp24_ci_fake import FakeGitHub
        m = _re.fullmatch(r"ci-([0-9]+)-0\.xml", p.name)
        if m:
            run = int(m.group(1))
        else:
            Repo._run += 1
            run = Repo._run
        try:
            prov = RE.read_embedded(p)
        except ET.ParseError:
            prov = {}
        head = prov.get("asmh.commit") or _git(self.root, "rev-parse", "HEAD")
        if all(prov.get(k) for k in RE.PROPS):
            RE.embed(p, {**prov, "asmh.github_run_id": str(run), "asmh.github_run_attempt": "1",
                         "asmh.github_sha": head, "asmh.github_repository": "pmgarg/asmh", "asmh.github_workflow": "ci"})
        gh = FakeGitHub()
        gh.add_run(run, head)
        gh.add_shard(run, 0, p.read_bytes())
        out = RE.ingest_ci(run, root=self.root, record_path=self.root / "candidates/integration/phase1-requirement-execution.json",
                           fetch=gh, candidate=head)
        if out["refused"]:
            raise RE.CIRefused("; ".join(x["reason"] for x in out["refused"]))
        return out["recorded"][0]

    def rows(self) -> dict[str, dict]:
        return {r["requirement"]: r for r in RC.checklist("1")}


BOTH = {"test_at_fr_xx_01_valid_proposal_is_committed": "passed", "test_at_fr_xx_01_direct_write_is_refused": "passed"}


@pytest.fixture
def repo(tmp_path, monkeypatch):
    return Repo(tmp_path / "r", monkeypatch)


def _not_done(row: dict) -> None:
    assert row["status"] not in ("DONE", "VALIDATED", "BUILDER_VALIDATED", "INDEPENDENTLY_VERIFIED", "DEFERRED",
                                 "ACCEPTED"), row
    assert row["reasons"] if "reasons" in row else row["open_reasons"], row


# ------------------------------------------------------------------------------------------------ positive controls

def test_positive_exact_mapped_executed_test_is_validated_and_counted_done(repo):
    repo.ingest(repo.junit(BOTH))
    r = repo.rows()["FR-XX-01"]
    # CP25 (CP24-01): the builder's complete claim is BUILDER_VALIDATED, waiting on the independent verdict (REVIEW)
    assert r["status"] == "BUILDER_VALIDATED" and r["reached"] == "BUILDER_VALIDATED" and r["blocked_on"] == "REVIEW", r
    at = r["acceptance_tests"][0]
    assert at["executed_nodes"] == sorted(f"tests/dev/test_x.py::{f}" for f in BOTH)
    assert at["provided_level"] == "COMPOSED" and at["required_level"] == "COMPOSED"
    rec = at["execution"][0]
    assert rec["commit"] == _git(repo.root, "rev-parse", "HEAD") and len(rec["junit_sha256"]) == 64
    assert rec["source"] == "CI" and rec["ci"]["artifact_digest"].startswith("sha256:")   # CP24: was LOCAL;
    assert rec["verification"] == "CI (verify with tools/requirement_execution.py verify-ci)"  # now only CI validates
    c = RC.counts(list(repo.rows().values()))
    assert c["all"]["BUILDER_VALIDATED"] == 1 and sum(c["all"][t] for t in RC.STATUSES) == 4
    assert c["all"]["DONE"] == c["all"]["INDEPENDENTLY_VERIFIED"] == 0   # CP25: DONE needs a signed verdict
    assert "ACCEPTED" not in RC.STATUSES


def test_evidence_recorded_before_the_outputs_commit_still_binds_the_candidate(repo):
    import requirement_execution as RE
    out = repo.root / "candidates/integration/phase1-requirement-checklist.md"
    out.write_text("v1\n", encoding="utf-8")
    repo.commit("an earlier checklist output")
    out.write_text("v2\n", encoding="utf-8")            # a modified TRACKED output (first porcelain line " M ...")
    assert RE.provenance(repo.root)["asmh.dirty"] == "false"
    repo.ingest(repo.junit(BOTH))
    assert RE.provenance(repo.root)["asmh.dirty"] == "false"   # the record written by ingest is an output too
    assert repo.rows()["FR-XX-01"]["status"] == "BUILDER_VALIDATED"
    repo.commit("checklist outputs only")             # only the evidence/output files change: same code tree
    assert repo.rows()["FR-XX-01"]["status"] == "BUILDER_VALIDATED"
    (repo.root / "asmh/x.py").write_text("X = 5\n", encoding="utf-8")
    assert RE.provenance(repo.root)["asmh.dirty"] == "true"    # a code change is not an output


# ------------------------------------------------------------------------------------------------ fail-closed cases

def test_comment_or_header_only_at_is_not_mapped_and_the_row_is_not_done(repo):
    import requirement_map as M
    funcs = M.test_functions(repo.root)
    assert funcs["tests/dev/test_x.py::test_unrelated_helper_behaviour"]["ats"] == []   # comment only
    assert all("AT-FR-XX-02" not in f["ats"] and "AT-FR-XX-03" not in f["ats"] for f in funcs.values())  # header
    repo.ingest(repo.junit({**BOTH, "test_unrelated_helper_behaviour": "passed"}))
    r = repo.rows()["FR-XX-02"]
    _not_done(r)
    assert r["status"] == "IMPLEMENTED" and any("no executable test" in x for x in r["reasons"]), r


def test_unrelated_test_is_not_proof_of_an_at(repo):
    """Reviewer's Y: ready story + an unrelated passing test + the AT id mentioned elsewhere -> not DONE."""
    m = good_map()
    m["rows"][1]["acceptance_tests"][0].update(
        nodes=[_node("test_unrelated_helper_behaviour")], positive=["tests/dev/test_x.py::test_unrelated_helper_behaviour"],
        builder_verdict="PROVES", verdict_reason="claimed")
    repo.write_map(m)
    repo.commit("map")
    repo.ingest(repo.junit({**BOTH, "test_unrelated_helper_behaviour": "passed"}))
    r = repo.rows()["FR-XX-02"]
    _not_done(r)
    assert any("does not name it" in x for x in r["reasons"]), r


@pytest.mark.parametrize("stories,why", [("S1.1.1 S1.9.9", "not in the frozen backlog"),
                                          ("S1.1", "ambiguous"), ("", "no story")])
def test_missing_unknown_or_ambiguous_story_prevents_done(repo, stories, why):
    """Reviewer's X: a ready story plus an absent one -> not DONE."""
    reqs = [list(x) for x in REQS]
    reqs[0][3] = stories
    _write_rtm(repo.root, [tuple(x) for x in reqs])
    m = good_map()
    m["rows"][0]["stories"] = stories.split()
    repo.write_map(m)
    repo.commit("rtm")
    repo.ingest(repo.junit(BOTH))
    r = repo.rows()["FR-XX-01"]
    _not_done(r)
    assert r["reached"] == "NOT_IMPLEMENTED" and any(why in x for x in r["reasons"]), r


@pytest.mark.parametrize("mapping", [{}, {"format": "asmh-requirement-map/1", "version": 1, "rows": []}, None])
def test_empty_or_absent_mapping_fails_closed_for_every_row(repo, mapping):
    p = repo.root / "candidates/integration/phase1-requirement-map.json"
    if mapping is None:
        p.unlink()
    else:
        repo.write_map(mapping)
    repo.commit("empty map")
    repo.ingest(repo.junit(BOTH))
    rows = repo.rows()
    assert len(rows) == 4
    for r in rows.values():
        _not_done(r)
        assert any("mapping" in x for x in r["reasons"]), r


def test_row_with_an_empty_acceptance_test_list_fails_closed(repo):
    m = good_map()
    m["rows"][0]["acceptance_tests"] = []
    repo.write_map(m)
    repo.commit("m")
    repo.ingest(repo.junit(BOTH))
    r = repo.rows()["FR-XX-01"]
    _not_done(r)
    assert any("empty mapping" in x for x in r["reasons"]), r


@pytest.mark.parametrize("mutate,why", [
    (lambda m: m["rows"][0]["acceptance_tests"].append(copy.deepcopy(m["rows"][0]["acceptance_tests"][0])), "duplicate"),
    (lambda m: m["rows"][0]["acceptance_tests"][0].update(id="AT-FR-XX-02"), "differ from the frozen RTM"),
    (lambda m: m["rows"][0]["acceptance_tests"][0].update(pass_condition="anything"), "pass condition differs"),
    (lambda m: m["rows"][0].update(clause="The plane may write."), "clause text differs"),
    (lambda m: m["rows"][0]["acceptance_tests"][0].update(independent_verdict="ACCEPTED"), "independent reviewer only"),
    (lambda m: m["rows"][0].update(status="ACCEPTED"), "never a builder value"),
    (lambda m: m["rows"][0]["acceptance_tests"][0]["nodes"].append({"id": "tests/dev/test_x.py::test_gone",
                                                                    "basis": "HAND_CHECKED", "level": "COMPOSED",
                                                                    "reason": "r"}), "not a test function"),
    (lambda m: m["rows"][0]["acceptance_tests"][0].update(builder_verdict="PROVES", verdict_reason=""), "without its reasoning"),
    (lambda m: m["rows"].append(copy.deepcopy(m["rows"][0])), "more than once"),
])
def test_duplicate_wrong_or_malformed_at_entry_fails_closed(repo, mutate, why):
    m = good_map()
    mutate(m)
    repo.write_map(m)
    repo.commit("bad map")
    repo.ingest(repo.junit(BOTH))
    r = repo.rows()["FR-XX-01"]
    _not_done(r)
    assert any(why in x for x in r["reasons"]), r


def test_fabricated_execution_records_do_not_count(repo):
    p = repo.junit(BOTH)
    repo.ingest(p)
    p.write_bytes(p.read_bytes() + b"\n")                              # digest no longer the recorded one
    r = repo.rows()["FR-XX-01"]
    _not_done(r)
    assert r["reached"] == "TEST_MAPPED" and any("digest" in x for x in r["reasons"]), r


def test_a_record_that_claims_passes_its_junit_does_not_show_does_not_count(repo):
    p = repo.junit({**BOTH, "test_at_fr_xx_01_direct_write_is_refused": "failed"})
    repo.ingest(p)
    rec = repo.root / "candidates/integration/phase1-requirement-execution.json"
    d = json.loads(rec.read_text())
    for n in d["records"][0]["nodes"]:
        d["records"][0]["nodes"][n] = "passed"                         # the record lies; the junit is the evidence
    rec.write_text(json.dumps(d))
    r = repo.rows()["FR-XX-01"]
    _not_done(r)
    assert any("do not match its junit" in x for x in r["reasons"]), r["reasons"]


def test_junit_without_provenance_does_not_count(repo):
    p = repo.junit(BOTH, provenance=False)
    with pytest.raises(ValueError, match="provenance"):
        repo.ingest(p)
    r = repo.rows()["FR-XX-01"]
    _not_done(r)
    assert r["reached"] == "TEST_MAPPED"


def test_stale_execution_record_of_another_commit_does_not_count(repo):
    repo.ingest(repo.junit(BOTH))
    (repo.root / "asmh/x.py").write_text("X = 2\n", encoding="utf-8")   # the code changes after the run
    repo.commit("code change")
    r = repo.rows()["FR-XX-01"]
    _not_done(r)
    assert r["reached"] == "TEST_MAPPED" and any("stale" in x for x in r["reasons"]), r


def test_uncommitted_code_change_makes_every_record_stale(repo):
    repo.ingest(repo.junit(BOTH))
    (repo.root / "asmh/x.py").write_text("X = 3\n", encoding="utf-8")
    r = repo.rows()["FR-XX-01"]
    _not_done(r)
    assert any("uncommitted" in x for x in r["reasons"]), r


def test_unexecuted_or_failed_test_is_only_test_mapped(repo):
    r = repo.rows()["FR-XX-01"]                                        # no record at all
    _not_done(r)
    assert r["reached"] == "TEST_MAPPED" and any("not executed" in x for x in r["reasons"]), r
    repo.ingest(repo.junit({"test_at_fr_xx_01_valid_proposal_is_committed": "passed",
                            "test_at_fr_xx_01_direct_write_is_refused": "skipped"}))
    r = repo.rows()["FR-XX-01"]
    _not_done(r)
    assert r["reached"] == "TEST_MAPPED", r


def test_component_evidence_where_composed_or_real_is_required_is_not_validated(repo):
    m = good_map()
    for n in m["rows"][0]["acceptance_tests"][0]["nodes"]:
        n["level"] = "COMPONENT"
    m["rows"][0]["acceptance_tests"][0]["provided_level"] = "COMPONENT"
    repo.write_map(m)
    repo.commit("component")
    repo.ingest(repo.junit(BOTH))
    r = repo.rows()["FR-XX-01"]
    _not_done(r)
    assert r["reached"] == "EXECUTED" and any("requires COMPOSED" in x for x in r["reasons"]), r
    m["rows"][0]["acceptance_tests"][0]["provided_level"] = "COMPOSED"   # a claim above what the nodes give
    repo.write_map(m)
    r = repo.rows()["FR-XX-01"]
    assert any("claims" in x for x in r["reasons"]) and r["status"] not in ("BUILDER_VALIDATED", "INDEPENDENTLY_VERIFIED"), r


def test_real_level_with_only_a_component_double_is_blocked_on_kvm(repo):
    m = good_map()
    m["rows"][0]["acceptance_tests"][0]["required_level"] = "REAL"
    repo.write_map(m)
    repo.commit("real")
    repo.ingest(repo.junit(BOTH))
    r = repo.rows()["FR-XX-01"]
    _not_done(r)
    assert r["status"] == "BLOCKED" and r["blocked_on"] == "KVM" and r["reached"] == "EXECUTED", r


def test_analysis_at_needs_measured_data_not_a_unit_test_of_the_formula(repo):
    repo.ingest(repo.junit({**BOTH, "test_overhead_formula_component": "passed"}))
    r = repo.rows()["FR-XX-04"]
    _not_done(r)
    assert any("measured data" in x for x in r["reasons"]), r


def test_missing_mandatory_control(repo):
    m = good_map()
    m["rows"][0]["mandatory"] = False                                   # MC = Yes recorded as optional
    repo.write_map(m)
    repo.commit("m")
    repo.ingest(repo.junit(BOTH))
    r = repo.rows()["FR-XX-01"]
    _not_done(r)
    assert any("mandatory" in x for x in r["reasons"]), r
    m = good_map()
    m["rows"][0]["acceptance_tests"][0]["negative"] = []                # the control's refusal case is not mapped
    repo.write_map(m)
    r = repo.rows()["FR-XX-01"]
    _not_done(r)
    assert any("negative" in x for x in r["reasons"]), r


def _cr(repo, status: str, body_extra: str = "", name: str = "CR-0099") -> None:
    (repo.root / "governance/change-requests" / f"{name}.md").write_text(
        f"# {name} - Phase 1 benchmark comparison moves to milestone B1 ({status})\n\n"
        f"* Status: **{status}** (owner card 2026-12-20 10:00 UTC \"Approve the scope CR\").\n\n"
        "Deferred to milestone **B1**: FR-XX-03 \"The harness shall re-measure the baselines under the full "
        f"controls.\" (S1.15.2).\n{body_extra}", encoding="utf-8")


DEFERRAL = {"cr": "CR-0099", "clause": "The harness shall re-measure the baselines under the full controls.",
            "owner_authorization": "owner card 2026-12-20 10:00 UTC", "milestone": "B1"}


def test_draft_only_deferral_never_classifies_deferred(repo):
    """Reviewer's Z: incomplete S1.15.2 is DEFERRED on a hard-coded draft. Now: no approved CR -> not DEFERRED."""
    r = repo.rows()["FR-XX-03"]
    _not_done(r)                                                        # no deferral recorded at all
    m = good_map()
    m["rows"][2]["deferral"] = dict(DEFERRAL)
    repo.write_map(m)
    r = repo.rows()["FR-XX-03"]                                         # CR absent
    _not_done(r)
    assert any("CR-0099" in x for x in r["reasons"]), r
    _cr(repo, "DRAFT")
    r = repo.rows()["FR-XX-03"]
    _not_done(r)
    assert any("not APPROVED" in x for x in r["reasons"]), r
    draft = repo.root / "candidates/integration/cp23-CR-DRAFT-phase1-scope.md"
    draft.write_text((repo.root / "governance/change-requests/CR-0099.md").read_text().replace("DRAFT", "APPROVED"))
    m["rows"][2]["deferral"]["cr"] = "../../candidates/integration/cp23-CR-DRAFT-phase1-scope"
    repo.write_map(m)
    r = repo.rows()["FR-XX-03"]                                         # alternate path: a draft outside governance
    _not_done(r)
    assert any("not a change-request id" in x for x in r["reasons"]), r


def test_approved_narrowly_scoped_cr_defers_only_what_it_names(repo):
    _cr(repo, "APPROVED")
    m = good_map()
    m["rows"][2]["deferral"] = dict(DEFERRAL)
    m["rows"][1]["deferral"] = {**DEFERRAL, "clause": REQS[1][1]}       # the CR does not name FR-XX-02
    m["rows"][0]["deferral"] = {**DEFERRAL}                             # nor may it defer a mandatory control
    repo.write_map(m)
    rows = repo.rows()
    r3 = rows["FR-XX-03"]
    assert r3["status"] == "DEFERRED" and r3["deferral"]["cr"] == "CR-0099" and r3["deferral"]["milestone"] == "B1", r3
    _not_done(rows["FR-XX-02"])
    assert any("does not name FR-XX-02" in x for x in rows["FR-XX-02"]["reasons"]), rows["FR-XX-02"]
    _not_done(rows["FR-XX-01"])
    assert any("mandatory" in x for x in rows["FR-XX-01"]["reasons"]), rows["FR-XX-01"]
    for bad in ({"milestone": "B2"}, {"owner_authorization": "owner said so"}, {"clause": "something else"}):
        m["rows"][2]["deferral"] = {**DEFERRAL, **bad}
        repo.write_map(m)
        _not_done(repo.rows()["FR-XX-03"])


def test_cr_trust_anchor_probes(repo):
    """ABSENT, EMPTY, OLDER COPY (the approved CR rolled back to its draft), ALTERNATE PATH (a symlink out of
    governance). ALTERED TOGETHER WITH ITS METADATA (an approved CR file rewritten with the deferral) is not detectable
    here: governance/ is protected (owner workflow); named as a residual."""
    m = good_map()
    m["rows"][2]["deferral"] = dict(DEFERRAL)
    repo.write_map(m)
    cr = repo.root / "governance/change-requests/CR-0099.md"
    _not_done(repo.rows()["FR-XX-03"])                                  # absent
    cr.write_text("", encoding="utf-8")
    _not_done(repo.rows()["FR-XX-03"])                                  # empty
    _cr(repo, "APPROVED")
    assert repo.rows()["FR-XX-03"]["status"] == "DEFERRED"              # positive control
    _cr(repo, "DRAFT - direction chosen by the owner, text not yet approved")
    _not_done(repo.rows()["FR-XX-03"])                                  # older (draft) copy
    _cr(repo, "APPROVED", name="CR-0098")
    cr.unlink()
    cr.symlink_to(repo.root / "governance/change-requests/CR-0098.md")
    _not_done(repo.rows()["FR-XX-03"])                                  # alternate path (symlink)


def test_execution_trust_anchor_probes(repo, tmp_path):
    """ABSENT junit, EMPTY junit, OLDER COPY (a junit of the previous commit), ALTERNATE PATH (a junit outside the
    evidence directory)."""
    import requirement_execution as RE
    p = repo.junit(BOTH)
    repo.ingest(p)
    p.unlink()
    _not_done(repo.rows()["FR-XX-01"])                                   # absent
    p.write_text("", encoding="utf-8")
    _not_done(repo.rows()["FR-XX-01"])                                   # empty
    old = repo.junit(BOTH, name="junit-old.xml")
    old_bytes = old.read_bytes()
    (repo.root / "asmh/x.py").write_text("X = 9\n", encoding="utf-8")
    repo.commit("next")
    old.write_bytes(old_bytes)
    (repo.root / "candidates/integration/phase1-requirement-execution.json").unlink()
    repo.ingest(old)
    r = repo.rows()["FR-XX-01"]
    _not_done(r)
    assert any("stale" in x for x in r["reasons"]), r                    # older copy
    outside = tmp_path / "junit.xml"
    outside.write_bytes(repo.junit(BOTH, name="junit-new.xml").read_bytes())
    with pytest.raises(ValueError, match="evidence directory"):
        RE.ingest(outside, root=repo.root, record_path=repo.root / "candidates/integration/phase1-requirement-execution.json")


def test_held_row_is_blocked_with_what_it_waits_on(repo):
    (repo.root / "candidates/integration/phase1-requirement-open.json").write_text(
        json.dumps({"rows": {"FR-XX-01": {"blocked_on": "OWNER", "reason": "owner key"}}}), encoding="utf-8")
    repo.commit("hold")
    repo.ingest(repo.junit(BOTH))
    r = repo.rows()["FR-XX-01"]
    assert r["status"] == "BLOCKED" and r["blocked_on"] == "OWNER" and r["reached"] == "EXECUTED", r


def test_run_tests_embeds_provenance_into_the_junit_report(repo):
    import requirement_execution as RE
    p = repo.junit(BOTH, provenance=False)
    RE.embed(p, RE.provenance(repo.root))
    prov = RE.read_embedded(p)
    assert prov["asmh.commit"] == _git(repo.root, "rev-parse", "HEAD") and prov["asmh.dirty"] in ("true", "false")
    rec = repo.ingest(p)
    assert rec["commit"] == prov["asmh.commit"] and rec["tree"] == prov["asmh.tree"]



def test_run_tests_writes_the_provenance_into_its_junit_report(tmp_path, monkeypatch):
    """tools/run_tests.py (what the CI shards run) embeds the commit/tree taken BEFORE pytest runs."""
    import importlib.util
    import requirement_execution as RE
    spec = importlib.util.spec_from_file_location("asmh_run_tests_prov", ROOT / "tools" / "run_tests.py")
    rt = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(rt)
    junit = tmp_path / "r.xml"

    def fake_pytest(cmd, **kw):
        assert f"--junitxml={junit}" in cmd
        junit.write_text('<testsuites><testsuite name="pytest" tests="1" skipped="0" failures="0" errors="0">'
                         '<testcase classname="tests.dev.test_x" name="test_a"/></testsuite></testsuites>')
        return subprocess.CompletedProcess(cmd, 0)
    monkeypatch.setattr(rt.subprocess, "run", fake_pytest)
    monkeypatch.setenv("ASMH_JUNIT", str(junit))
    monkeypatch.setattr(rt.RE, "provenance", lambda root: {"asmh.commit": "c" * 40, "asmh.tree": "t" * 40,
                                                            "asmh.dirty": "false"})
    assert rt.main(["tests/dev/test_x.py"]) == 0
    assert RE.read_embedded(junit) == {"asmh.commit": "c" * 40, "asmh.tree": "t" * 40, "asmh.dirty": "false"}
    monkeypatch.undo()
    real = RE.provenance(ROOT)
    assert real["asmh.commit"] == subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True,
                                                 text=True).stdout.strip()


# ------------------------------------------------------------------------------------------------ the real mapping

def test_the_committed_mapping_covers_every_frozen_phase1_requirement_and_validates():
    import requirement_map as M
    m = M.load(M.MAP)
    per, glob = M.validate(m, "1")
    assert glob == [] and {k: v for k, v in per.items() if v} == {}
    rtm = [r["req_id"] for r in csv.DictReader((ROOT / "design/baseline/07-rtm.csv").open()) if r["phase"].strip() == "1"]
    assert [r["requirement"] for r in m["rows"]] == rtm and len(rtm) == 152
    assert sum(r["mandatory"] for r in m["rows"]) == 94
    assert isinstance(m["version"], int) and m["version"] >= 1


def test_the_reviewers_six_sampled_rows_have_an_explicit_builder_verdict_and_are_not_done():
    import requirement_map as M
    rows = {r["requirement"]: r for r in M.load(M.MAP)["rows"]}
    # checkpoint 30 (lane L2b, 86a3ecb6): NFR-SE-05 and FR-GT-01 are proven on the composed plane (builder PROVES with identified
    # positive and negative cases); it may reach BUILDER_VALIDATED once CI ingests it, never DONE without the reviewer
    # exit candidate (cp33): NFR-SE-09's phase 1 part is proven on a ControlPlane trial with merges and in E05 on KVM
    # (test_cp33_source_provenance; positive and three negative cases); same rule, never DONE without the reviewer
    proven_later = {"NFR-SE-05", "FR-GT-01", "NFR-SE-09"}
    for rid in ("NFR-PF-02", "NFR-SE-02", "NFR-SE-05", "FR-RT-09", "NFR-SE-09", "FR-GT-01"):
        at = rows[rid]["acceptance_tests"][0]
        allowed = ("PROVES",) if rid in proven_later else ("PARTIAL", "DOES_NOT_PROVE")   # pinned per row
        assert at["builder_verdict"] in allowed and len(at["verdict_reason"]) > 40, rid
    live = {r["requirement"]: r for r in RC.checklist("1")}
    for rid in ("NFR-PF-02", "NFR-SE-02", "NFR-SE-05", "FR-RT-09", "NFR-SE-09", "FR-GT-01"):
        barred = ("INDEPENDENTLY_VERIFIED",) if rid in proven_later else ("BUILDER_VALIDATED", "INDEPENDENTLY_VERIFIED")
        assert live[rid]["reached"] not in barred, rid


def test_no_hardcoded_deferral_remains():
    src = (ROOT / "tools/requirement_checklist.py").read_text()
    assert "DEFERRED_STORIES" not in src and "S1.15.2" not in src
    assert "git\", \"-C\", str(ROOT), \"grep\"" not in src                # no global grep of AT mentions
