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
            assert r["status"] != "DONE" and any("not mapped" in x for x in r["open_reasons"]), r


def test_a_row_the_per_at_pass_holds_is_never_done_and_says_what_blocks_it():
    import json
    held = json.loads(RC.OPEN.read_text())["rows"]
    rows = {r["requirement"]: r for r in RC.checklist("1")}
    assert held and set(held) <= set(rows)
    for rid, h in held.items():
        assert rows[rid]["status"] != "DONE", rid
        assert rows[rid]["blocked_on"] == h["blocked_on"] in {"CODE", "KVM", "OWNER", "CR", "PHASE", "REVIEW"}, rid
        assert any(x.startswith("per-AT pass:") for x in rows[rid]["open_reasons"]), rid
    for r in rows.values():
        assert (r["status"] == "DONE") == (r["blocked_on"] == ""), r["requirement"]


def test_an_at_named_only_outside_tests_does_not_count(monkeypatch):
    import subprocess
    real = subprocess.run
    def fake(cmd, **kw):
        assert cmd[-1] == "tests" and "asmh" not in cmd, cmd
        return real(cmd, **kw)
    monkeypatch.setattr(RC.subprocess, "run", fake)
    RC.mapped_acceptance_tests()


def test_the_report_never_says_complete():
    text = RC.render(RC.checklist("1"), "1")
    import re
    assert "DONE" in text and "PARTIAL" in text and not re.search(r"(?<![a-z_])complete\b", text.lower())
