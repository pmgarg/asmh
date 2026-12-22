"""Checkpoint 27 review (checklist provenance): the checklist's `candidate` names the CODE commit its execution
records bind, not the hand-off commit it is regenerated at."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import requirement_checklist as RC  # noqa: E402


def _summary(monkeypatch, tmp_path, commits, head="h" * 40):
    ex = tmp_path / "exec.json"
    ex.write_text('{"records": [' + ",".join(
        '{"junit": "j%d.xml", "source": "CI", "commit": "%s", "tree": "t", "sha256": "s", "nodes": {}}' % (i, c)
        for i, c in enumerate(commits)) + "]}", encoding="utf-8")
    monkeypatch.setattr(RC, "EXECUTION", ex)
    monkeypatch.setattr(RC.RE, "verify", lambda root, path: ({}, [], head))
    monkeypatch.setattr(RC.RE, "flaky_nodes", lambda results: {})
    return RC.execution_summary()


def test_candidate_is_the_code_commit_the_records_bind(monkeypatch, tmp_path):
    s = _summary(monkeypatch, tmp_path, ["c" * 40, "c" * 40])
    assert s["candidate"] == "c" * 40 and s["checked_at"] == "h" * 40 and s["code_commits"] == ["c" * 40]
    md = RC.render([], "1", s, [], [])
    assert f"Candidate commit {'c' * 40} (the code commit the execution records bind); checked at {'h' * 40}" in md


def test_records_on_two_commits_or_none_name_no_single_code_candidate(monkeypatch, tmp_path):
    s = _summary(monkeypatch, tmp_path, ["a" * 40, "b" * 40])
    assert s["candidate"] == "h" * 40 and s["code_commits"] == ["a" * 40, "b" * 40]
    s = _summary(monkeypatch, tmp_path, [])
    assert s["candidate"] == "h" * 40 and s["code_commits"] == []
