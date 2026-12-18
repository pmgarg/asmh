"""tools/requirement_checklist.py (owner standing rule 2026-12-18 19:04 UTC): every requirement of the phase is a row,
the counts add up, and no row is DONE unless its stories are ready AND its frozen acceptance test is named by a test."""
import csv
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import requirement_checklist as RC  # noqa: E402


def test_every_phase1_requirement_is_a_row_and_done_needs_a_mapped_acceptance_test():
    rows = RC.checklist("1")
    rtm = [r["req_id"] for r in csv.DictReader((ROOT / "design/baseline/07-rtm.csv").open()) if r["phase"].strip() == "1"]
    assert [r["requirement"] for r in rows] == rtm
    assert {r["status"] for r in rows} <= {"DONE", "PARTIAL", "MISSING", "DEFERRED"}
    for r in rows:
        if r["status"] == "DONE":
            assert not r["unmapped_acceptance_tests"] and set(r["story_status"].values()) == {"DONE"}, r
        if r["unmapped_acceptance_tests"]:
            assert r["status"] != "DONE" and "not mapped" in r["open_reasons"][0], r


def test_the_report_never_says_complete():
    text = RC.render(RC.checklist("1"), "1")
    assert "DONE" in text and "PARTIAL" in text and "complete" not in text.lower()
