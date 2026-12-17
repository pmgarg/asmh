"""Review E06 (CR-0012 amendment 3 item 3): exact criterion coverage is bidirectional AND one-to-one, and criteria whose
whitespace may carry meaning are never matched automatically (left for a human QA)."""
from __future__ import annotations

import pytest

from asmh.core.api import PolicyDenied
from asmh.verify.manifest import STRUCTURED_MARKS, criteria_coverage, structured_criterion
from tests.dev import test_qa_preattestation_signed as S

A = {"given": "a manager with a pending expense of 120 EUR", "when": "the manager approves it",
     "then": "the expense status is APPROVED"}
B = {"given": "a submitted expense", "when": "it is exported", "then": "it is in the CSV"}


def test_one_to_one_match_with_whitespace_and_nfc_normalisation():
    trial = {"r.AC1": dict(A, given="a manager with a  pending expense of 120 EUR "), "r.AC2": B}
    ref = {"x.AC1": A, "x.AC2": B}
    assert criteria_coverage(["r.AC1", "r.AC2"], trial, ref) == ({"r.AC1": "x.AC1", "r.AC2": "x.AC2"}, [], [])


def test_duplicate_trial_texts_leave_both_unmatched():
    trial = {"r.AC1": A, "r.AC2": dict(A, then="the expense status is APPROVED ")}   # same text after normalisation
    m, unmatched, missing = criteria_coverage(["r.AC1", "r.AC2"], trial, {"x.AC1": A})
    assert m == {} and unmatched == ["r.AC1", "r.AC2"] and missing == ["x.AC1"]


def test_duplicate_reference_texts_leave_both_unmatched():
    m, unmatched, missing = criteria_coverage(["r.AC1"], {"r.AC1": A}, {"x.AC1": A, "x.AC2": dict(A)})
    assert m == {} and unmatched == ["r.AC1"] and missing == ["x.AC1", "x.AC2"]


@pytest.mark.parametrize("then", [
    "the response body is `{\"status\":  \"APPROVED\"}`",       # code span: two spaces are part of the value
    'the export line reads "Expense  120"',                      # quoted string
    "the row is | id | status |",                                # table
    "the JSON is {\"a\": 1}",                                    # JSON
    "the log has two lines:\nAPPROVED\nAUDITED",                 # line structure
    "the note is “paid  in full”",                     # typographic quotes
])
def test_whitespace_meaningful_criteria_go_to_a_human_qa(then):
    c = dict(A, then=then)
    assert structured_criterion(c)
    m, unmatched, missing = criteria_coverage(["r.AC1"], {"r.AC1": c}, {"x.AC1": c})   # even identical text
    assert m == {} and unmatched == ["r.AC1"] and missing == ["x.AC1"]


def test_plain_text_with_apostrophes_is_not_structured():
    assert not structured_criterion(dict(A, then="the manager's approval is recorded"))
    assert "'" not in STRUCTURED_MARKS


def test_registration_refuses_duplicate_trial_texts_end_to_end(tmp_path_factory):
    d = tmp_path_factory.mktemp("qa-keys")
    keys = {n: S._key(d, n) for n in ("qa",)}
    reg = S.QaSignerRegister([S.register_entry(keys["qa"][1], S.QA_ID, use="QUALIFIED", registered_by="owner")])
    t, att = S.Trial(reg), S.attest(keys)
    crit = {"given": "a manager with a pending expense of 120 EUR", "when": "the manager approves it",
            "then": "the expense status is APPROVED and an audit entry is recorded"}
    t.edit_criteria([dict(crit, id=f"{t.rid}.AC1"), dict(crit, id=f"{t.rid}.AC2")])
    with pytest.raises(PolicyDenied, match="human QA registration is needed"):
        t.register(att)
    assert t.pv.manifest_ready(t.p.prj)[0] is False
