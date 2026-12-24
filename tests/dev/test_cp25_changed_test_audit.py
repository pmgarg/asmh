"""Checkpoint 24 independent review CP24-05 (P2): the changed-test audit extended to the code candidate.

candidates/integration/cp25-changed-test-audit.md classifies the 13 assertion-like lines removed in 469654d..dd85cf5
(dd85cf5..dca1f90 removed none). Three were WEAKENED; each is restored here with an equal or stronger assertion and a
positive control, against the production code the removed line guarded:

* W5 (test_requirement_checklist.py:19, removed): a DONE row needed every phase story CANDIDATE_READY with composed or
  execution evidence. The CP23-01 checklist decouples the story register from the AT evidence (VALIDATED needs the
  stories IMPLEMENTED and no open integration item, plus CI-executed AT evidence), and the rewritten test asserted no
  story condition at all. Restored: a VALIDATED row has every phase story implemented with no open integration item,
  and every VALIDATED row whose stories are not all ready is NAMED in the checklist's reconciliation (never silent).
* W6 (test_requirement_checklist.py:16): the status set was pinned literally; the rewrite compares with the module's
  own constant. Restored: the literal tuple.
* W8 (test_cp23_trial_requirement_review.py:96 and :136): the owner's command was pinned exactly, its credential the
  exported $ASMH_REVIEWER_CREDENTIAL_FILE. The rewrite pins export/import exactly but sign_offline only by its first two
  words and never asserts where the credential comes from. Restored: the exact sign_offline argv of both owner steps.
* W7 (test_requirement_checklist.py:41, REPLACED, strengthened here): the AT grep scanned tests only; now an AT is
  mapped only through test functions under the test roots.

Zero cost: the real tree read-only, the synthetic repository of test_cp24_requirement_map.py, temp packets."""
from __future__ import annotations

import json
import shlex
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import requirement_checklist as RC  # noqa: E402
import requirement_map as M  # noqa: E402
from tests.dev.test_cp24_requirement_map import BOTH, Repo  # noqa: E402

READY = ("COMPOSED_EVIDENCED", "EXECUTION_EVIDENCED")


@pytest.fixture
def repo(tmp_path, monkeypatch):
    return Repo(tmp_path / "r", monkeypatch)


def _register(root: Path) -> dict:
    return json.loads((root / "candidates/integration/phase1-traceability-register.json").read_text())


# ---------------------------------------------------------------------------------------------- W5 (removed :19)
def test_w5_a_validated_row_on_the_real_tree_has_implemented_stories_and_any_unready_story_is_named():
    rows = RC.checklist("1")
    reg_doc = json.loads(RC.REGISTER.read_text())
    reg = {r["story"]: r for r in reg_doc["rows"]}
    recon = RC.reconcile(rows, reg_doc)
    # on the committed candidate (its CI evidence current) there are VALIDATED rows (31 at dca1f90); on a later code
    # commit before its CI run none is VALIDATED (stale evidence), and the synthetic tests below are the controls
    validated = [r for r in rows if r["status"] == "BUILDER_VALIDATED"]
    ready_rows = unready_rows = 0
    for r in validated:
        assert r["story_status"], r["requirement"]
        for s in r["story_status"]:
            assert reg[s]["class"] in RC.IMPLEMENTED_CLASSES and reg[s].get("implementation"), (r["requirement"], s)
            assert reg[s]["evidence_readiness"] != "OPEN_INTEGRATION", (r["requirement"], s)
        all_ready = all(reg[s]["class"] == "CANDIDATE_READY" and reg[s]["evidence_readiness"] in READY
                        for s in r["story_status"])
        named = [x for x in recon if x.startswith(f"{r['requirement']}: checklist BUILDER_VALIDATED")]
        if all_ready:
            ready_rows += 1
            assert not named, named
        else:                                                          # the old DONE rule would not hold: say so
            unready_rows += 1
            assert len(named) == 1 and all(s in named[0] for s in r["story_status"]), (r["requirement"], recon)
    assert unready_rows == sum(1 for x in recon if ": checklist BUILDER_VALIDATED" in x)
    assert not validated or ready_rows


@pytest.mark.parametrize("cls, readiness, why", [
    ("INCOMPLETE", "COMPOSED_EVIDENCED", "not implemented"),
    ("CANDIDATE_READY", "OPEN_INTEGRATION", "open integration"),
])
def test_w5_a_story_not_implemented_or_with_an_open_integration_item_keeps_the_row_from_validated(
        repo, cls, readiness, why):
    repo.ingest(repo.junit(BOTH))
    assert repo.rows()["FR-XX-01"]["status"] == "BUILDER_VALIDATED"           # positive control: the ready story
    doc = _register(repo.root)
    for r in doc["rows"]:
        if r["story"] == "S1.1.1":
            r.update({"class": cls, "evidence_readiness": readiness,
                      "open_integration": ["an item"] if readiness == "OPEN_INTEGRATION" else []})
    (repo.root / "candidates/integration/phase1-traceability-register.json").write_text(json.dumps(doc))
    repo.commit("register")
    repo.ingest(repo.junit(BOTH))                                      # CI evidence of this very commit
    r = repo.rows()["FR-XX-01"]
    assert r["status"] != "BUILDER_VALIDATED" and r["reached"] != "BUILDER_VALIDATED" and r["blocked_on"], r
    assert any(why in x for x in r["reasons"]), r["reasons"]


def test_w5_a_validated_row_whose_story_is_only_unverified_is_named_in_the_reconciliation(repo):
    repo.ingest(repo.junit(BOTH))
    doc = _register(repo.root)
    mine = lambda recon: [x for x in recon if x.startswith("FR-XX-01:")]                     # noqa: E731
    assert mine(RC.reconcile(list(repo.rows().values()), doc)) == []  # control: every story ready, nothing to say
    for r in doc["rows"]:
        if r["story"] == "S1.1.1":
            r["class"] = "UNVERIFIED"
    (repo.root / "candidates/integration/phase1-traceability-register.json").write_text(json.dumps(doc))
    repo.commit("register")
    repo.ingest(repo.junit(BOTH))
    rows = list(repo.rows().values())
    row = next(r for r in rows if r["requirement"] == "FR-XX-01")
    assert row["status"] == "BUILDER_VALIDATED"                                # the AT evidence decides (CP23-01) ...
    recon = RC.reconcile(rows, doc)
    assert len(mine(recon)) == 1 and mine(recon)[0].startswith("FR-XX-01: checklist BUILDER_VALIDATED") \
        and "S1.1.1 UNVERIFIED" in mine(recon)[0], recon
    text = RC.render(rows, "1", RC.execution_summary(), register_drift=[], recon=recon)
    assert "S1.1.1 UNVERIFIED" in text                                 # ... and the report says the story is not ready


# ---------------------------------------------------------------------------------------------- W6 (removed :16)
def test_w6_the_status_set_is_pinned_literally():
    assert RC.STATUSES == ("NOT_IMPLEMENTED", "IMPLEMENTED", "TEST_MAPPED", "EXECUTED_LOCAL", "EXECUTED", "BUILDER_VALIDATED",
                           "INDEPENDENTLY_VERIFIED",
                           "BLOCKED", "DEFERRED", "PART_DEFERRED")   # PART_DEFERRED: CR-0037 (checkpoint 30)
    rows = RC.checklist("1")
    assert {r["status"] for r in rows} <= set(RC.STATUSES)
    assert {r["reached"] for r in rows} <= set(RC.TIERS)
    assert not ({r["status"] for r in rows} & {"DONE", "ACCEPTED", "PARTIAL", "MISSING"})


# ---------------------------------------------------------------------------------------------- W7 (replaced :41)
def test_w7_only_test_functions_under_the_test_roots_can_map_an_at():
    assert M.TEST_ROOTS == ("tests", "acceptance") and M.COLLECTED == ("tests/dev", "acceptance")
    funcs = M.test_functions(ROOT)
    assert funcs and all(k.startswith(("tests/", "acceptance/")) for k in funcs)
    assert not [k for k in funcs if k.startswith(("asmh/", "tools/", "candidates/"))]


def test_w7_an_at_named_only_in_production_code_maps_nothing(repo):
    """A function named like an AT test in asmh/ (outside the test roots) is not a test function: a node naming it is
    refused and the row is not executed."""
    (repo.root / "asmh/x.py").write_text("X = 1\n\n\ndef test_at_fr_xx_01_valid_proposal_is_committed():\n"
                                         "    '''AT-FR-XX-01'''\n", encoding="utf-8")
    repo.commit("an AT-named function in production code")
    m = json.loads((repo.root / "candidates/integration/phase1-requirement-map.json").read_text())
    m["rows"][0]["acceptance_tests"][0]["nodes"].append(
        {"id": "asmh/x.py::test_at_fr_xx_01_valid_proposal_is_committed", "basis": "REFERENCES_AT",
         "level": "COMPOSED"})
    repo.write_map(m)
    repo.commit("map")
    assert "asmh/x.py::test_at_fr_xx_01_valid_proposal_is_committed" not in M.test_functions(repo.root)
    repo.ingest(repo.junit(BOTH))
    r = repo.rows()["FR-XX-01"]
    assert r["status"] != "BUILDER_VALIDATED" and any("not a test function" in x for x in r["reasons"]), r["reasons"]


# ---------------------------------------------------------------------------------------------- W8 (removed :96, :136)
def _packets(tmp_path: Path) -> tuple[Path, str]:
    from asmh.evals.requirement_review import MAP_PACKET_FILE, PACKET_FILE
    review, prj = tmp_path / "requirement-review", "prj_01MA000000000000000000000W"
    (review / prj).mkdir(parents=True)
    (review / prj / MAP_PACKET_FILE).write_text("{}")
    (review / prj / "rev_1").mkdir()
    (review / prj / "rev_1" / PACKET_FILE).write_text(json.dumps({"ask": "ask-1", "review_id": "rev_1"}))
    return review, prj


def test_w8_the_owner_signs_offline_with_exactly_the_printed_command_and_their_exported_credential(tmp_path):
    from asmh.evals.requirement_review import LEDGER_DIR, owner_steps
    review, prj = _packets(tmp_path)
    steps = owner_steps(review, prj)
    assert [s["step"] for s in steps] == ["stakeholder-map", "requirement-review"]      # positive control: both asks
    for s in steps:
        req, out = Path(s["transfer_out"]), Path(s["out"])
        signed = out.stem + ".owner-decision.json"
        assert shlex.split(s["sign_offline"]) == [
            "python", "tools/reviewer_cli.py", "sign-offline", "--request", req.name, "--expect-digest",
            "$REQUEST_DIGEST", "--credential-file", "$ASMH_REVIEWER_CREDENTIAL_FILE", "--out", signed], s
        assert str(review) not in s["sign_offline"] and str(tmp_path) not in s["sign_offline"]  # no runner path
        assert s["transfer_back"] == str(Path(s["packet"]).with_name(signed))
        for k in ("export", "import"):                                 # the runner's commands never take the key
            assert "--credential-file" not in s[k] and "CREDENTIAL" not in s[k], s[k]
        assert shlex.split(s["export"])[:3] == ["python", "tools/reviewer_cli.py", "export-request"]
        assert shlex.split(s["import"])[:3] == ["python", "tools/reviewer_cli.py", "import-decision"]
        assert str(review / LEDGER_DIR) in s["import"]
