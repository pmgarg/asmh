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
