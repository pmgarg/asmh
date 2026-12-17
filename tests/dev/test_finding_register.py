"""tools/finding_register.py: review status from the reviews only, per-owner parts, entry checks."""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
import finding_register as fr  # noqa: E402


def _setup(tmp_path: Path, reviews: list[dict], files: dict[str, list[dict]]) -> Path:
    d = tmp_path / "findings"
    d.mkdir()
    (d / "reviews.json").write_text(json.dumps({"reviews": reviews}))
    for name, entries in files.items():
        (d / name).write_text(json.dumps({"findings": entries}))
    (tmp_path / "asmh").mkdir()
    (tmp_path / "asmh/x.py").write_text("def f():\n    pass\n")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests/t.py").write_text("def test_neg():\n    pass\n")
    return d


def _entry(fid: str, status: str, **kw) -> dict:
    return {"id": fid, "title": "t", "owners": ["A"], "root_cause": "r", "correction": "c",
            "builder_status": status, "code": ["asmh/x.py"], "negative_tests": ["tests/t.py::test_neg"],
            "limitations": ["none observed"], **kw}


def test_reviewer_silence_is_not_closure(tmp_path):
    d = _setup(tmp_path, [{"id": "R1", "raised": ["F1", "F2"]}, {"id": "R2", "closed": ["F1"]}],
               {"ws-a.json": [_entry("F1", "CORRECTED"), _entry("F2", "CORRECTED")]})
    rows, problems = fr.load(d, tmp_path)
    st = {r["id"]: r["review_status"] for r in rows}
    assert st == {"F1": "CLOSED", "F2": "NOT_RESTATED"} and problems == []


def test_a_finding_with_one_part_still_open_is_not_reported_corrected(tmp_path):
    d = _setup(tmp_path, [{"id": "R1", "raised": ["F1"]}],
               {"ws-a.json": [_entry("F1", "IN_PROGRESS")], "ws-d.json": [_entry("F1", "CORRECTED", owners=["D"])]})
    rows, problems = fr.load(d, tmp_path)
    (r,) = rows
    assert problems == [] and r["builder_status"] == "IN_PROGRESS" and r["owners"] == ["A", "D"]
    assert [p["builder_status"] for p in r["parts"]] == ["IN_PROGRESS", "CORRECTED"]
    assert "ws-d.json: CORRECTED" in fr.render(rows, problems)


def test_the_same_owner_cannot_enter_a_finding_twice(tmp_path):
    d = _setup(tmp_path, [{"id": "R1", "raised": ["F1"]}],
               {"ws-a.json": [_entry("F1", "CORRECTED"), _entry("F1", "IN_PROGRESS")]})
    _, problems = fr.load(d, tmp_path)
    assert problems == ["F1: entered twice in ws-a.json"]


def test_corrected_needs_a_negative_test_and_evidence_or_limitation(tmp_path):
    bad = _entry("F1", "CORRECTED", negative_tests=[], limitations=[])
    d = _setup(tmp_path, [{"id": "R1", "raised": ["F1", "F2"]}],
               {"ws-a.json": [bad, _entry("F2", "CORRECTED", negative_tests=["tests/t.py::test_missing"])]})
    _, problems = fr.load(d, tmp_path)
    assert "F1: CORRECTED needs at least one negative test" in problems
    assert "F1: CORRECTED needs production evidence or a limitation saying why there is none" in problems
    assert "F2: test tests/t.py::test_missing is not defined" in problems


def test_a_finding_without_any_owner_entry_is_missing(tmp_path):
    d = _setup(tmp_path, [{"id": "R1", "raised": ["F1"]}], {"ws-a.json": []})
    rows, problems = fr.load(d, tmp_path)
    assert rows[0]["builder_status"] == "MISSING" and problems == ["F1: no owner entry"]


def test_the_committed_register_has_no_problems():
    rows, problems = fr.load()
    assert problems == [] and rows
