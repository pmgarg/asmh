"""Checkpoint 17 review section 10: the phase 1 traceability register covers every phase 1 story of the frozen
backlog, each with its requirements and an evidence class, and never shows a story ACCEPTED."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
import traceability_register as T  # noqa: E402


def test_the_register_covers_all_105_phase_1_stories_with_a_class_and_no_acceptance():
    reg = T.build()
    assert reg["stories"] == 105 and not reg["missing_from_ledger"]
    assert all(x["requirements"] and x["class"] for x in reg["rows"])
    assert "ACCEPTED" not in reg["classes"]
    assert set(reg["classes"]) <= {"CANDIDATE_READY", "IMPLEMENTED_CONNECTED", "IMPLEMENTED_NOT_COMPOSED",
                                   "UNVERIFIED", "INCOMPLETE", "BLOCKED_ON_OWNER"}


def test_an_implemented_story_without_recorded_ci_is_unverified_and_open_integration_keeps_it_uncomposed():
    assert T.classify({"status": "IMPLEMENTED", "candidate": {}})[0] == "UNVERIFIED"
    assert T.classify({"status": "IMPLEMENTED", "candidate": {"ci_run": "x"}, "evidence_scope": "INTEGRATED",
                       "integration_pending": ["B: something"]})[0] == "IMPLEMENTED_NOT_COMPOSED"
    assert T.classify({"status": "IMPLEMENTED", "candidate": {"ci_run": "x"}, "evidence_scope": "INTEGRATED",
                       "integration_pending": [{"item": "y", "exercised": "t::t"}]})[0] == "IMPLEMENTED_CONNECTED"


def test_evidence_readiness_keeps_the_kinds_apart_and_never_hides_an_open_integration_item():
    """Checkpoint 18 review CP18-08: component, contract, composed and execution evidence are listed separately; an open
    mandatory integration item makes the story OPEN_INTEGRATION whatever else it records."""
    e = {"status": "CANDIDATE_READY", "acceptance_tests": ["tests/dev/test_k1_contract.py::t", "tests/dev/test_x.py::t"],
         "integrated_tests": ["tests/dev/test_integration_flow.py::t"],
         "candidate": {"extra_runs": ["https://github.com/pmgarg/asmh/actions/runs/1"]}}
    assert set(T.evidence_kinds(e)) == {"COMPONENT", "CONTRACT", "COMPOSED", "EXECUTION"}
    assert T.readiness(e) == "EXECUTION_EVIDENCED"
    assert T.readiness({**e, "integration_pending": [{"item": "B: wire it"}]}) == "OPEN_INTEGRATION"
    assert T.readiness({**e, "integration_pending": [{"item": "B", "exercised": "t::t"}]}) == "EXECUTION_EVIDENCED"
    assert T.readiness({"acceptance_tests": ["tests/dev/test_x.py::t"]}) == "COMPONENT_ONLY"
    assert T.readiness({}) == "NO_EVIDENCE"


def test_a_note_naming_an_owner_prerequisite_does_not_make_a_story_owner_blocked():
    """CP18-08: S1.15.1 is not exclusively blocked on the owner; only an explicit ledger `blocked_on: OWNER` is."""
    note = {"status": "IN_PROGRESS", "note": "needs the owner's held-out suite"}
    assert T.classify(note)[0] == "INCOMPLETE"
    assert T.classify({**note, "blocked_on": "OWNER"})[0] == "BLOCKED_ON_OWNER"


def test_a_builder_hold_only_lowers_a_story_and_never_raises_or_accepts_it():
    """Checkpoint 23 (checkpoint 22 re-review: S1.17.7 misrepresented readiness; the ledger is protected): a builder hold
    adds an open integration item and, with reopen, classifies the story INCOMPLETE; it never raises a class, never
    removes a ledger item and never turns a story ACCEPTED."""
    ready = {"status": "CANDIDATE_READY", "evidence_scope": "INTEGRATED",
             "integrated_tests": ["tests/dev/test_integration_flow.py::t"],
             "integration_pending": [{"item": "ledger item"}]}
    held = T.apply_holds(ready, [{"item": "owner conditions open", "source": "review", "since": "d"}])
    assert T.readiness(held) == "OPEN_INTEGRATION" and T.classify(held)[0] == "CANDIDATE_READY"
    assert [x["item"] for x in held["integration_pending"]][0] == "ledger item"       # ledger item kept
    reopened = T.apply_holds(ready, [{"item": "x", "reopen": True}])
    assert T.classify(reopened)[0] == "INCOMPLETE" and reopened["ledger_status_before_hold"] == "CANDIDATE_READY"
    assert T.apply_holds({"status": "IN_PROGRESS"}, [{"item": "x", "reopen": True}])["status"] == "IN_PROGRESS"
    assert T.apply_holds({"status": "ACCEPTED"}, [{"item": "x", "reopen": True}])["status"] == "ACCEPTED"   # not ours
    assert T.apply_holds(ready, []) is ready                                          # no hold: the ledger as is


def test_the_checkpoint_23_holds_reopen_the_requirement_review_and_data_protection_stories():
    """S1.17.7 (FR-RQ-13, owner conditions), S1.13.1 and S1.13.4 (per-project protection, owner decision 1) are not
    shown complete; S1.10.2 keeps its decision 4 item open; every hold names a phase 1 story."""
    reg = T.build()
    rows = {x["story"]: x for x in reg["rows"]}
    assert not reg["bad_holds"]
    for s in ("S1.17.7", "S1.13.1", "S1.13.4"):
        assert rows[s]["class"] == "INCOMPLETE" and rows[s]["evidence_readiness"] == "OPEN_INTEGRATION", s
        assert rows[s]["builder_holds"] or rows[s]["ledger_status"] != "CANDIDATE_READY", s   # hold or owner's ledger
    assert rows["S1.10.2"]["evidence_readiness"] == "OPEN_INTEGRATION"
    assert "ACCEPTED" not in reg["classes"]
