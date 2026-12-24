"""S2.8.4 part 1: the nine seeded-defect acceptance tests on a REAL product, archived for human review (FR-EV-21; AT-FR-EV-21).

Every case runs the production path: ProductValidationService with the real build, the Docker product sandbox, the real ledger
dependency, the headless-browser adapter and the API adapter. For each seeded defect:

* the product's own unit tests PASS on the defective variant (the defect is invisible to them);
* the session at the stage that must catch it is FAIL with the expected defect class, a routed defect ticket with reproduction
  steps and a regression test id, and an evidence bundle whose digest re-derives from the stored bundle;
* the positive controls pass: the correct product at RELEASE_CANDIDATE, and a clean merge tree at MERGE_CANDIDATE.

The five exploratory cases (dead control, FE/BE mismatch, no persistence, state lost on restart, crash) are also found by the
product_explorer job ALONE (no journeys, checks, examples or expected values), i.e. without prior knowledge of the defect.

With ``ASMH_APV_ARCHIVE=<file.json>`` the run writes the archive (per case: stage, subject, unit test results, verdict, reasons,
tickets, binding, evidence digest and its re-derivation, screenshot and observation counts; the exploration-alone results). The
archive is builder evidence for the human review AT-FR-EV-21 requires; it is not that review."""
from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path

import pytest

from asmh.verify.explorer_job import ExplorationJob, job_inputs
from asmh.verify.product_runtime import ProductSandbox, run_lifecycle
from asmh.verify.product_validation import digest as pv_digest
from asmh.verify.service import CONTROLLER, DockerExecutor, freeze, parse_junit

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_explorer_job import REAL_EXPECT  # noqa: E402
from test_merge_tree_regression import repository, snap  # noqa: E402
from test_product_runtime import SAMPLE, SEEDED, SERVICES, git, needs_grader  # noqa: E402
from test_product_validation import ENV, REQV, UI_SEEDED, real_manifest, real_service  # noqa: E402

# the nine seeded defects of FR-EV-21: (variant, stage that must catch it, defect classes that count)
NINE = {
    "cannot_start": ("INCREMENT", {"START_FAILURE"}),
    "dead_control": ("INCREMENT", {"CONTROL_NO_EFFECT"}),
    "fe_be_mismatch": ("INCREMENT", {"INTERFACE_MISMATCH"}),
    "no_persistence": ("INCREMENT", {"NOT_PERSISTED", "STATE_LOST_ON_RESTART"}),
    "state_lost_on_restart": ("INCREMENT", {"STATE_LOST_ON_RESTART"}),
    "crash_in_journey": ("INCREMENT", {"CRASH", "SERVER_ERROR"}),
    "mock_hides_integration": ("INCREMENT", {"DEPENDENCY_UNREACHABLE"}),
    "packaging_differs": ("RELEASE_CANDIDATE", {"PACKAGING_DIFFERENCE"}),
    "regression_after_integration": ("MERGE_CANDIDATE", {"REGRESSION_AFTER_INTEGRATION"}),
}
EXPLORATORY = ("dead_control", "fe_be_mismatch", "no_persistence", "state_lost_on_restart", "crash_in_journey")
ARCHIVE: dict = {"format": "asmh-apv-seeded-acceptance/1", "requirement": "FR-EV-21", "story": "S2.8.4",
                 "evidence_class": "DEVELOPMENT builder evidence (human review pending)", "cases": {}, "controls": {},
                 "exploration_alone": {}}


@pytest.fixture(scope="module", autouse=True)
def archive():
    yield ARCHIVE
    path = os.environ.get("ASMH_APV_ARCHIVE")
    if path:
        ARCHIVE["commit"] = os.environ.get("GITHUB_SHA") or git(Path(__file__).resolve().parents[2], "rev-parse", "HEAD")
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_text(json.dumps(ARCHIVE, indent=1, sort_keys=True, default=str))


def variant_snapshot(tmp: Path, variant: str | None):
    repo = tmp / "repo"
    shutil.copytree(SAMPLE / "repo", repo)
    if variant:
        f, old, new = (SEEDED | UI_SEEDED)[variant]
        text = (repo / f).read_text()
        assert old in text, (variant, old)
        (repo / f).write_text(text.replace(old, new))
    git(repo, "init", "-q")
    git(repo, "add", "-A")
    git(repo, "-c", "user.name=b", "-c", "user.email=b@x", "commit", "-q", "-m", variant or "correct")
    return freeze(repo, git(repo, "rev-parse", "HEAD"), tmp / "snap")


def unit_tests(tmp: Path, fc) -> dict:
    ws = tmp / "unit-ws"
    shutil.copytree(fc.root, ws)
    r = DockerExecutor().pytest(ws, ["tests/unit_checks.py"], ["."], 120)
    cases = parse_junit(r.junit)
    return {"exit_code": r.exit_code, "cases": len(cases), "passed": sum(1 for c in cases if c[2] == "PASS"),
            "all_pass": r.exit_code == 0 and bool(cases) and all(c[2] == "PASS" for c in cases)}


def summarise(s, sess) -> dict:
    rec = sess.record
    bundle = s.store.get(CONTROLLER, "evidence", rec["evidence_digest"], purpose="FR-EV-21 acceptance archive")
    shots = [o for o in bundle["observations"] if isinstance(o.get("browser"), dict) and o["browser"].get("digest")]
    return {"stage": rec["stage"], "subject": rec["binding"]["artifact"], "verdict": rec["verdict"], "reasons": rec["reasons"][:12],
            "binding": rec["binding"], "phases": rec["phases"], "evidence_digest": rec["evidence_digest"],
            "evidence_digest_rederived": pv_digest(bundle), "observations": len(bundle["observations"]),
            "screenshots": [o["browser"]["digest"] for o in shots][:20], "comparisons": {k: v.get("verdict") for k, v in rec["comparisons"].items()},
            "session_record_digest": pv_digest(rec),
            "tickets": [{"id": t, "class": s.tickets[t].record["class"], "where": s.tickets[t].record.get("where"),
                         "route": s.tickets[t].record["route"], "regression_test": s.tickets[t].record["regression_test"],
                         "reproduction_steps": len(s.tickets[t].record.get("reproduction") or [])
                         if isinstance(s.tickets[t].record.get("reproduction"), list) else 1}
                        for t in rec["defect_tickets"]]}


@needs_grader
@pytest.mark.parametrize("defect", list(NINE))
def test_seeded_defect_is_caught_on_the_real_product_while_unit_tests_pass(tmp_path, defect):
    stage, classes = NINE[defect]
    s = real_service()
    if defect == "regression_after_integration":
        r = repository(tmp_path)
        unit = unit_tests(tmp_path / "u", snap(r, tmp_path, "merge_b", "unit"))
        for rev in ("a", "b"):
            assert s.validate(snap(r, tmp_path, rev, f"alone-{rev}"), "INCREMENT", REQV, environment=ENV).verdict == "PASS", rev
        sess = s.validate(snap(r, tmp_path, "merge_b", "merge"), stage, REQV, environment=ENV, subject=r["tree_b"],
                          candidate_alone=snap(r, tmp_path, "b", "cand"))
        merge_ok = s.merge_check(REQV, ENV)("task-b", r["tree_b"])[0]
    else:
        fc = variant_snapshot(tmp_path, defect)
        unit = unit_tests(tmp_path, fc)
        sess = s.validate(fc, stage, REQV, environment=ENV)
        merge_ok = None
    out = summarise(s, sess)
    out.update(unit_tests=unit, expected_classes=sorted(classes), merge_authorised=merge_ok)
    found = {t["class"] for t in out["tickets"]}
    out["caught"] = bool(out["verdict"] == "FAIL" and classes & found and unit["all_pass"])
    ARCHIVE["cases"][defect] = out
    assert unit["all_pass"], unit                                       # invisible to the product's own unit tests
    assert out["verdict"] == "FAIL" and classes & found, (out["reasons"], found)
    assert out["evidence_digest"] == out["evidence_digest_rederived"]
    assert all(t["route"] and t["regression_test"] and t["reproduction_steps"] for t in out["tickets"])
    assert merge_ok in (None, False)
    if stage == "INCREMENT" and defect not in ("cannot_start",):
        assert out["screenshots"], "UI evidence: the browser adapter captured the pages"


@needs_grader
def test_positive_control_correct_product_passes_release_candidate(tmp_path):
    s = real_service()
    sess = s.validate(variant_snapshot(tmp_path, None), "RELEASE_CANDIDATE", REQV, environment=ENV)
    out = summarise(s, sess)
    ARCHIVE["controls"]["correct_release_candidate"] = out
    assert out["verdict"] == "PASS" and out["tickets"] == [] and out["evidence_digest"] == out["evidence_digest_rederived"], out["reasons"]
    assert s.apv_items(sess.record["binding"]["artifact"], REQV, ENV)["APV-1"]["outcome"] == "PASS"


@needs_grader
def test_positive_control_clean_merge_tree_passes(tmp_path):
    r = repository(tmp_path)
    s = real_service()
    sess = s.validate(snap(r, tmp_path, "merge_c", "merge"), "MERGE_CANDIDATE", REQV, environment=ENV, subject=r["tree_c"],
                      candidate_alone=snap(r, tmp_path, "c", "cand"))
    out = summarise(s, sess)
    out["merge_authorised"] = s.merge_check(REQV, ENV)("task-c", r["tree_c"])[0]
    ARCHIVE["controls"]["clean_merge_tree"] = out
    assert out["verdict"] == "PASS" and out["merge_authorised"], out["reasons"]


@needs_grader
@pytest.mark.parametrize("defect", [*EXPLORATORY, None])
def test_exploratory_cases_found_without_prior_knowledge(tmp_path, defect):
    m = real_manifest()
    with ProductSandbox(variant_snapshot(tmp_path, defect), m, SERVICES, packaged=True) as sb:
        assert run_lifecycle(sb.act, m)["HEALTH"] == "PASS"
        r = ExplorationJob(sb.act, job_inputs(m)).run()
    ARCHIVE["exploration_alone"][defect or "clean"] = {
        "inputs_digest": r["inputs_digest"], "trajectory_digest": r["trajectory_digest"], "actions": r["actions"],
        "complete": r["complete"], "findings": [(f["class"], f["where"], f["source"]) for f in r["findings"]]}
    if defect is None:
        assert r["findings"] == [] and r["complete"]
    else:
        assert REAL_EXPECT[defect] & {f["class"] for f in r["findings"]}, r["findings"]
