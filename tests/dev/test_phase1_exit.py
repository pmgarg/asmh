"""tools/phase1_exit.py coverage: readiness per exit item from the ledger, never a PASS verdict."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import phase1_exit as X  # noqa: E402


def tree(tmp: Path, stories: dict, tests: str = "def test_a():\n    pass\n") -> Path:
    (tmp / "governance/exit-reports/templates").mkdir(parents=True)
    (tmp / "design/baseline").mkdir(parents=True)
    (tmp / "tests").mkdir()
    (tmp / "tests/t.py").write_text(tests)
    (tmp / "governance/exit-reports/templates/phase-1.json").write_text(json.dumps({
        "mandatory_acceptance": {"items": [{"id": "FR-A"}, {"id": "FR-B"}, {"id": "FR-C"}]},
        "functional_acceptance": {"items": []}}))
    (tmp / "governance/implementation-ledger.json").write_text(json.dumps({"requirements": {}, "stories": stories}))
    (tmp / "design/baseline/07-rtm.csv").write_text("req_id,test_id,stories\nFR-A,AT-FR-A,S1.1\n")
    return tmp


def story(status, reqs, tests, commit=True):
    c = {"branch": "b", "handoff": "h"}
    if commit:
        c.update(commit="a" * 40, ci_run="https://example/run/1")
    return {"status": status, "requirements": reqs, "acceptance_tests": tests, "candidate": c}


def test_readiness_needs_candidate_ready_stories_with_ci_and_an_existing_named_test(tmp_path):
    root = tree(tmp_path, {
        "S1.1": story("CANDIDATE_READY", ["FR-A"], ["tests/t.py::test_a"]),
        "S1.2": story("CANDIDATE_READY", ["FR-B"], ["tests/t.py::test_missing"]),        # named test absent
        "S0.9": story("ACCEPTED", ["FR-C"], ["tests/t.py::test_a"]),                   # phase 0 story: ignored
    })
    cov = X.coverage(root)["sections"]["mandatory_acceptance"]
    got = {r["id"]: r["readiness"] for r in cov["items"]}
    assert got == {"FR-A": "READY", "FR-B": "PENDING", "FR-C": "GAP"}
    assert cov["counts"] == {"READY": 1, "PENDING": 1, "GAP": 1}
    b = next(r for r in cov["items"] if r["id"] == "FR-B")
    assert b["stories"][0]["missing_tests"] == ["tests/t.py::test_missing"]


def test_one_unready_story_keeps_the_item_pending_and_nothing_is_ever_pass(tmp_path):
    root = tree(tmp_path, {
        "S1.1": story("CANDIDATE_READY", ["FR-A"], ["tests/t.py::test_a"]),
        "S1.2": story("IMPLEMENTED", ["FR-A"], ["tests/t.py::test_a"], commit=False),
    })
    cov = X.coverage(root)
    assert cov["sections"]["mandatory_acceptance"]["items"][0]["readiness"] == "PENDING"
    assert "PASS" not in json.dumps(cov) and "PASS" not in X.markdown(cov).replace("PASS /", "")


def test_parametrised_test_ids_resolve_to_their_function(tmp_path):
    root = tree(tmp_path, {"S1.1": story("CANDIDATE_READY", ["FR-A"], ["tests/t.py::test_a[memory]"])})
    assert X.coverage(root)["sections"]["mandatory_acceptance"]["items"][0]["readiness"] == "READY"


def test_the_exit_packet_asks_for_the_verifiers_qualification(tmp_path, monkeypatch, capsys):
    """EV2-08 (FR-VR-19, CR-0073): a ready story is not enough while no signed held-out result is in force."""
    import pytest

    from asmh.evals import heldout_approval as H
    root = tree(tmp_path, {"S1.1": story("CANDIDATE_READY", ["FR-A", "FR-VR-19"], ["tests/t.py::test_a"])})
    f = root / "governance/exit-reports/templates/phase-1.json"
    f.write_text(f.read_text().replace('{"id": "FR-C"}', '{"id": "FR-VR-19"}'))

    def row(q=None):
        cov = X.coverage(root, q)
        return next(r for r in cov["sections"]["mandatory_acceptance"]["items"] if r["id"] == "FR-VR-19"), X.markdown(cov)
    r, md = row()
    assert r["readiness"] == "PENDING" and "not asked" in r["qualification"]["problems"][0] and "NOT in force: not asked" in md
    assert row({"in_force": False, "problems": ["the owner revoked the approval"]})[0]["readiness"] == "PENDING"
    assert row({"in_force": True, "problems": []})[0]["readiness"] == "READY"
    args = ["coverage", "--root", str(root), "--json", str(tmp_path / "o.json")]
    with pytest.raises(SystemExit):
        X.main(args + ["--heldout-result", "r.json"])                                # some of the files are no question
    files = [x for n in ("heldout-result", "approvals", "register", "microvm-artefacts", "microvm-rootfs") for x in (f"--{n}", n)]
    asked = []
    monkeypatch.setattr(H, "protected_status", lambda *a: asked.append(a) or {"in_force": True, "problems": []})
    assert X.main(args + files) == 0 and asked[0][0] == "heldout-result"
    items = json.loads((tmp_path / "o.json").read_text())["sections"]["mandatory_acceptance"]["items"]
    assert next(r for r in items if r["id"] == "FR-VR-19")["readiness"] == "READY"
    monkeypatch.undo()
    files[3] = str(ROOT / "governance/x.json")                                        # approvals from the checkout
    assert X.main(args + files) == 0
    assert "inside the checkout" in (tmp_path / "o.json").read_text()
