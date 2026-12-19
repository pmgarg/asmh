"""tools/finding_register.py: DEFERRED must name an exact APPROVED change request (checkpoint 23 review, carried into
the CP24 evidence pack). Before this test the checker accepted any non-empty carried_by (a story id, a draft, free
text) as the basis of a deferral: a builder could move a finding out of its open set by naming anything.

Trust anchor: governance/change-requests/CR-NNNN.md in the checked root (owner-only path, CODEOWNERS /governance/);
the checker reads it and never writes it. Five probes: ABSENT, EMPTY, OLDER COPY (the PROPOSED revision), ALTERED
TOGETHER WITH ITS OWN METADATA (a draft heading with an APPROVED line; an approved CR for another finding) and
ALTERNATE PATH/ROOT (a CR-like file outside governance/change-requests, a symlink into it). Positive control: an
approved CR that names the finding."""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
import finding_register as fr  # noqa: E402

APPROVED_CR = ("# CR-0901 - Defer the benchmark comparison clause (APPROVED)\n"
               "* Status: **APPROVED** by the owner 2026-12-19 (card \"Approve\").\n"
               "* Defers F1 (benchmark comparison) to phase 4.\n")


def _root(tmp_path: Path, carried_by, crs: dict[str, str] | None = None) -> tuple[Path, Path]:
    d = tmp_path / "candidates/integration/findings"
    d.mkdir(parents=True)
    (d / "reviews.json").write_text(json.dumps({"reviews": [{"id": "R1", "raised": ["F1"]}]}))
    e = {"id": "F1", "title": "t", "owners": ["A"], "root_cause": "r", "correction": "c",
         "builder_status": "DEFERRED", "code": ["asmh/x.py"], "carried_by": carried_by}
    (d / "ws-a.json").write_text(json.dumps({"findings": [e]}))
    (tmp_path / "asmh").mkdir()
    (tmp_path / "asmh/x.py").write_text("def f():\n    pass\n")
    cr_dir = tmp_path / "governance/change-requests"
    cr_dir.mkdir(parents=True)
    for name, text in (crs or {}).items():
        (cr_dir / name).write_text(text)
    return d, tmp_path


def _problems(tmp_path, carried_by, crs=None) -> list[str]:
    d, root = _root(tmp_path, carried_by, crs)
    return fr.load(d, root)[1]


def _refused(problems: list[str]) -> bool:
    return any(p.startswith("F1: DEFERRED") for p in problems)


def test_a_story_id_alone_does_not_defer(tmp_path):
    assert _refused(_problems(tmp_path, "S1.15.2"))


def test_free_text_does_not_defer(tmp_path):
    assert _refused(_problems(tmp_path, ["benchmark-only work, see scope direction"]))


def test_absent_change_request_does_not_defer(tmp_path):
    assert _refused(_problems(tmp_path, ["CR-0901"]))


def test_empty_change_request_does_not_defer(tmp_path):
    assert _refused(_problems(tmp_path, ["CR-0901"], {"CR-0901.md": ""}))


def test_empty_carried_by_does_not_defer(tmp_path):
    assert _refused(_problems(tmp_path, []))


def test_the_older_proposed_revision_does_not_defer(tmp_path):
    older = APPROVED_CR.replace("(APPROVED)", "(PROPOSED)").replace("**APPROVED** by the owner 2026-12-19 "
                                                                    "(card \"Approve\")", "PROPOSED")
    assert _refused(_problems(tmp_path, ["CR-0901"], {"CR-0901.md": older}))


def test_a_draft_heading_with_an_approved_line_does_not_defer(tmp_path):
    forged = APPROVED_CR.replace("# CR-0901 -", "# CR-0901 DRAFT -")
    assert _refused(_problems(tmp_path, ["CR-0901"], {"CR-0901.md": forged}))


def test_an_approved_change_request_for_another_finding_does_not_defer(tmp_path):
    other = APPROVED_CR.replace("Defers F1", "Defers F7")
    assert _refused(_problems(tmp_path, ["CR-0901"], {"CR-0901.md": other}))


def test_an_approved_looking_file_outside_governance_does_not_defer(tmp_path):
    p = tmp_path / "candidates/integration/CR-0901.md"
    p.parent.mkdir(parents=True, exist_ok=True)
    d, root = _root(tmp_path, ["candidates/integration/CR-0901.md"])
    p.write_text(APPROVED_CR)
    assert _refused(fr.load(d, root)[1])
    d2, root2 = _root(tmp_path / "b", ["candidates/integration/cp23-CR-DRAFT-phase1-scope.md"])
    assert _refused(fr.load(d2, root2)[1])


def test_a_symlink_into_governance_does_not_defer(tmp_path):
    outside = tmp_path / "outside.md"
    outside.write_text(APPROVED_CR)
    d, root = _root(tmp_path / "r", ["CR-0901"])
    (root / "governance/change-requests/CR-0901.md").symlink_to(outside)
    assert _refused(fr.load(d, root)[1])


def test_positive_control_an_approved_change_request_naming_the_finding_defers(tmp_path):
    assert _problems(tmp_path, ["CR-0901"], {"CR-0901.md": APPROVED_CR}) == []
    # the unbolded form used by the earliest approved CRs (CR-0002, CR-0003) is accepted too
    plain = APPROVED_CR.replace("**APPROVED**", "APPROVED")
    assert _problems(tmp_path / "p", ["CR-0901"], {"CR-0901.md": plain}) == []


def test_the_committed_register_defers_nothing_without_an_approved_change_request():
    rows, problems = fr.load()
    assert problems == []
    assert all(r["builder_status"] != "DEFERRED" for r in rows)
