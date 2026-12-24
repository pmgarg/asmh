"""Checkpoint 30 (owner decision 2, 2026-12-23, CR-0037): the requirement checklist can report a PART of an AT's clause
as deferred to a later milestone by an APPROVED change request, never as passed.

Protected evidence tools changed (CR-0032; identical change on the governance branch): tools/requirement_map.py
(`deferred_parts` well-formed only on a PARTIAL verdict blocked on PHASE) and tools/requirement_checklist.py
(`deferred_parts_check`, the AT's PHASE_PART and the row status PART_DEFERRED).

What must hold (and what each test shows):
* a deferred part never counts as passed: the AT stays below BUILDER_VALIDATED, the row never reaches
  BUILDER_VALIDATED or DONE, and the reasons say "<part>: deferred to <milestone> (<CR>), not tested";
* a mandatory row may have a deferred part (only the part is deferred), but its phase 1 part needs the full
  BUILDER_VALIDATED proof: CI execution, the required level, an identified positive AND negative assertion each at
  the required level, production code paths; anything missing keeps the row out of PART_DEFERRED;
* the deferral must cite an APPROVED CR in governance/change-requests that names the requirement and carries the
  part's clause text, owner authorization and milestone: a draft, a missing CR, a CR naming another requirement or
  lacking the text never qualifies;
* a builder hold keeps the row out of PART_DEFERRED; `deferred_parts` beside a PROVES verdict, or not blocked on
  PHASE, is a mapping error.

Each test builds the small real repository of tests/dev/test_cp24_requirement_map.py (git, frozen RTM / AT catalogue,
register, mapping, CI-ingested JUnit records with scenario-hit records) and runs the checklist over it.
"""
from __future__ import annotations

import copy
import json

import pytest

from tests.dev.test_cp24_requirement_map import BOTH, RC, Repo, _ev, _node, good_map  # noqa: F401

PART = "a release shall commit every valid proposal on the release candidate"
AUTH = "owner decision 2 (2026-12-23), CR-0099"
MILESTONE = "phase 4"
CR_TEXT = f"""# CR-0099 - test record: the release part of FR-XX-01 is tested in phase 4 (APPROVED)

* Status: **APPROVED**. Owner decision cited by the map rows as "{AUTH}".

## Normative text

> The release part of FR-XX-01 ("{PART}") is deferred to {MILESTONE}; its phase 1 part must pass now.
"""


@pytest.fixture
def repo(tmp_path, monkeypatch):
    return Repo(tmp_path / "r", monkeypatch)


def _cr(repo, text=CR_TEXT, name="CR-0099"):
    (repo.root / f"governance/change-requests/{name}.md").write_text(text, encoding="utf-8")


def _partial_map(parts=None, **at_changes):
    """good_map() with FR-XX-01 (mandatory) PARTIAL, blocked on PHASE, its release part deferred."""
    m = good_map()
    at = m["rows"][0]["acceptance_tests"][0]
    at.update(builder_verdict="PARTIAL", blocked_on="PHASE",
              verdict_reason="phase 1 part proven; the release part is deferred to phase 4 (CR-0099)",
              deferred_parts=parts if parts is not None else [
                  {"clause_part": PART, "cr": "CR-0099", "owner_authorization": AUTH, "milestone": MILESTONE}])
    at.update(at_changes)
    return m


def _run(repo, m, outcomes=BOTH):
    repo.write_map(m)
    repo.commit("map")
    repo.ingest(repo.junit(outcomes))
    return repo.rows()["FR-XX-01"]


def test_a_validly_deferred_part_is_reported_deferred_never_passed(repo):
    _cr(repo)
    r = _run(repo, _partial_map())
    at = r["acceptance_tests"][0]
    assert r["mandatory"] and r["status"] == "PART_DEFERRED" and r["reached"] == "EXECUTED", r
    assert r["blocked_on"] == "PHASE" and r["independent_verdict"] is None
    assert at["deferred_parts"] == [{"clause_part": PART, "cr": "CR-0099", "owner_authorization": AUTH,
                                     "milestone": MILESTONE}] and at["deferred_part_problems"] == []
    assert f"AT-FR-XX-01: {PART}: deferred to {MILESTONE} (CR-0099), not tested" in r["reasons"]
    assert not any("passed" in x and PART in x for x in r["reasons"])
    c = RC.counts(list(repo.rows().values()))
    assert c["mandatory"]["PART_DEFERRED"] == 1 and c["mandatory"]["BUILDER_VALIDATED"] == 0
    assert c["all"]["DONE"] == 0 and sum(c["all"][s] for s in RC.STATUSES) == 4


def test_without_the_deferral_the_same_partial_row_is_only_blocked(repo):
    m = _partial_map()
    del m["rows"][0]["acceptance_tests"][0]["deferred_parts"]
    r = _run(repo, m)
    assert r["status"] == "BLOCKED" and r["reached"] == "EXECUTED", r


@pytest.mark.parametrize("cr_text,why", [
    (None, "no such change request"),
    (CR_TEXT.replace("(APPROVED)", "(DRAFT)").replace("Status: **APPROVED**", "Status: DRAFT"), "not APPROVED"),
    (CR_TEXT.replace("FR-XX-01", "FR-XX-02"), "does not name FR-XX-01"),
    (CR_TEXT.replace(PART, "another clause"), "clause_part not in the approved text"),
    (CR_TEXT.replace(AUTH, "the owner said so"), "owner_authorization not in the approved text"),
], ids=["absent", "draft", "other-requirement", "clause-text-missing", "authorization-missing"])
def test_a_deferral_without_an_approved_cr_carrying_its_text_never_qualifies(repo, cr_text, why):
    if cr_text is not None:
        _cr(repo, cr_text)
    r = _run(repo, _partial_map())
    at = r["acceptance_tests"][0]
    assert r["status"] not in ("PART_DEFERRED", "BUILDER_VALIDATED", "INDEPENDENTLY_VERIFIED"), r
    assert at["deferred_parts"] == [] and any(why in x for x in at["deferred_part_problems"]), at
    assert any(why in x for x in r["reasons"]), r["reasons"]


def test_a_draft_or_free_text_reference_is_not_a_cr(repo):
    _cr(repo)
    r = _run(repo, _partial_map(parts=[{"clause_part": PART, "cr": "cp23-CR-DRAFT-D", "owner_authorization": AUTH,
                                        "milestone": MILESTONE}]))
    assert r["status"] != "PART_DEFERRED" and any("not a CR-NNNN" in x for x in r["reasons"]), r


def test_the_phase_part_needs_its_refusal_case(repo):
    """Mandatory row: the phase 1 part without a negative case is not proven, so the row is not PART_DEFERRED."""
    _cr(repo)
    r = _run(repo, _partial_map(negative=[]))
    assert r["status"] == "BLOCKED" and any("no negative case mapped" in x for x in r["reasons"]), r


def test_the_phase_part_needs_every_case_at_the_required_level(repo):
    """The AT's provided level is COMPOSED (the negative node composes the plane), but its only positive case is a
    COMPONENT assertion: the phase part is not proven at the required level, so the row is not PART_DEFERRED."""
    extra = ('\n\ndef test_at_fr_xx_01_component_commit_rule():\n'
             '    """Proves AT-FR-XX-01 (component): the commit rule alone."""\n'
             '    assert ControlPlane().commit("rule") == "committed"  # AT-FR-XX-01: POSITIVE component-commit-rule\n')
    with (repo.root / "tests/dev/test_x.py").open("a", encoding="utf-8") as f:
        f.write(extra)
    _cr(repo)
    comp = "tests/dev/test_x.py::test_at_fr_xx_01_component_commit_rule"
    neg = "tests/dev/test_x.py::test_at_fr_xx_01_direct_write_is_refused"
    m = _partial_map(nodes=[_node("test_at_fr_xx_01_component_commit_rule", level="COMPONENT"),
                            _node("test_at_fr_xx_01_direct_write_is_refused")],
                     positive=[_ev(comp, "component-commit-rule")], negative=[_ev(neg, "direct-write-denied")])
    r = _run(repo, m, {"test_at_fr_xx_01_component_commit_rule": "passed",
                       "test_at_fr_xx_01_direct_write_is_refused": "passed"})
    assert r["acceptance_tests"], r["reasons"]
    at = r["acceptance_tests"][0]
    assert at["provided_level"] == "COMPOSED" and at["evidence_level"]["positive"] == "COMPONENT", at
    assert r["status"] == "BLOCKED" and r["reached"] == "EXECUTED", r
    assert any("no identified positive assertion passed in CI at the required level COMPOSED" in x
               for x in r["reasons"]), r["reasons"]


def test_the_phase_part_must_have_executed_in_ci(repo):
    _cr(repo)
    r = _run(repo, _partial_map(), {"test_at_fr_xx_01_valid_proposal_is_committed": "passed",
                                    "test_at_fr_xx_01_direct_write_is_refused": "failed"})
    assert r["status"] not in ("PART_DEFERRED", "BUILDER_VALIDATED") and r["reached"] != "EXECUTED", r


def test_the_phase_part_needs_its_production_code_paths(repo):
    _cr(repo)
    r = _run(repo, _partial_map(code_paths=[]))
    assert r["status"] == "BLOCKED" and any("no production code path named" in x for x in r["reasons"]), r


def test_a_builder_hold_keeps_the_row_out_of_part_deferred(repo):
    _cr(repo)
    (repo.root / "candidates/integration/phase1-requirement-open.json").write_text(json.dumps(
        {"rows": {"FR-XX-01": {"blocked_on": "PHASE", "reason": "held by the per-AT pass"}}}), encoding="utf-8")
    r = _run(repo, _partial_map())
    assert r["status"] == "BLOCKED" and r["reasons"][0].startswith("builder hold"), r


@pytest.mark.parametrize("change,why", [
    ({"builder_verdict": "PROVES"}, "deferred_parts need builder_verdict PARTIAL and blocked_on PHASE"),
    ({"blocked_on": "CODE"}, "deferred_parts need builder_verdict PARTIAL and blocked_on PHASE"),
    ({"deferred_parts": []}, "deferred_parts must be a non-empty list when present"),
    ({"deferred_parts": [{"clause_part": PART, "cr": "CR-0099", "milestone": MILESTONE}]},
     "needs exactly clause_part, cr, owner_authorization, milestone"),
], ids=["beside-proves", "not-blocked-on-phase", "empty", "no-authorization"])
def test_a_malformed_partial_deferral_is_a_mapping_error_and_the_row_is_not_assessed(repo, change, why):
    _cr(repo)
    r = _run(repo, _partial_map(**change))
    assert any(why in x for x in r["reasons"]), r["reasons"]                 # reported as a mapping error of the row
    assert r["status"] not in ("PART_DEFERRED", "BUILDER_VALIDATED") and r["acceptance_tests"] == [], r


def test_a_fully_proven_row_is_unchanged_by_the_new_status(repo):
    """Regression: a PROVES row without deferred parts still reaches BUILDER_VALIDATED (blocked on REVIEW)."""
    m = copy.deepcopy(good_map())
    r = _run(repo, m)
    assert r["status"] == "BUILDER_VALIDATED" and r["blocked_on"] == "REVIEW"
    assert r["acceptance_tests"][0]["deferred_parts"] == []


def test_a_cr_that_names_the_requirement_apart_from_the_part_never_qualifies(repo):
    """Checkpoint 30 cold review: an APPROVED CR that mentions the requirement in one place ("does not change
    FR-XX-01") and carries the clause sentence elsewhere (about another requirement) defers nothing for FR-XX-01."""
    unrelated = (f"# CR-0099 - test record: another requirement's release part (APPROVED)\n\n"
                 f"* Status: **APPROVED**. Owner decision cited as \"{AUTH}\".\n\n"
                 "This record does not change FR-XX-01.\n\n## Normative text\n\n"
                 f"> The release part of FR-XX-02 (\"{PART}\") is deferred to {MILESTONE}.\n")
    _cr(repo, unrelated)
    r = _run(repo, _partial_map())
    at = r["acceptance_tests"][0]
    assert r["status"] != "PART_DEFERRED" and at["deferred_parts"] == [], r
    assert any("names FR-XX-01 together with the part's clause text" in x for x in at["deferred_part_problems"]), at
    _cr(repo)                                             # positive control: the same part in FR-XX-01's own item
    r = _run(repo, _partial_map())
    assert r["status"] == "PART_DEFERRED", r


def test_a_part_wrapped_over_the_lines_of_a_quoted_paragraph_qualifies(repo):
    """Checkpoint 30: CR-0037 states each release part inside a quoted, wrapped list item ("> ... the same semantics\\n
    >       failing the gate of a release (L02)."). The part is found across the line breaks once the quote markers are
    read away, and still only inside the one item that names the requirement."""
    words = PART.split()
    wrapped = " ".join(words[:4]) + "\n>       " + " ".join(words[4:])
    text = CR_TEXT.replace(f'("{PART}")', f'("{wrapped}")')
    assert PART not in text
    _cr(repo, text)
    r = _run(repo, _partial_map())
    assert r["status"] == "PART_DEFERRED" and r["acceptance_tests"][0]["deferred_part_problems"] == [], r
    _cr(repo, text.replace("FR-XX-01 (", "FR-XX-02 (") + "\nThis record also names FR-XX-01 elsewhere.\n")
    r = _run(repo, _partial_map())                        # negative: the wrapped part sits in another requirement's item
    assert r["status"] != "PART_DEFERRED", r
    assert any("together with the part's clause text" in x for x in r["acceptance_tests"][0]["deferred_part_problems"])
