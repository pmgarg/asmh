"""S0.5.1 (FR-AD-04), S0.5.4 (FR-AD-06): standards control records and exception classes. Builder tests."""
import pathlib
import subprocess
import sys
from datetime import datetime, timedelta, timezone

import pytest

from asmh.core.api import freeze, thaw
from asmh.gates.api import EXCEPTION_CLASSES, check_records, control_records, exception_decision

ROOT = pathlib.Path(__file__).resolve().parents[2]
NOW = datetime(2026, 12, 11, 12, tzinfo=timezone.utc)
REL, SCOPE = "sha256:" + "a" * 64, "sha256:" + "b" * 64


def waiver(**over):
    w = dict(release_digest=REL, scope_digest=SCOPE, reason="r", compensating_controls=["c"],
             expires_at=(NOW + timedelta(days=7)).isoformat(), requester="alice", approver="bob", risk_class="MEDIUM")
    w.update(over)
    return w


LEGAL = dict(authority="Data Protection Authority", legal_basis_ref="decision 2026/17",
             expires_at=(NOW + timedelta(days=30)).isoformat())


def row(cls):
    return next(r for r in control_records() if r["exception_class"] == cls)


def decide(r, **kw):
    return exception_decision(r, release_digest=REL, scope_digest=SCOPE, now=NOW, **kw)


def test_records_in_sync_with_baseline_document_16():
    subprocess.run([sys.executable, str(ROOT / "tools/gen_standards_controls.py"), "--check"], check=True)


def test_every_row_has_exception_class_and_applicable_rows_are_complete():
    recs = control_records()
    assert len(recs) == 31 and {r["system"] for r in recs} == {"PLATFORM", "PRODUCT"}
    assert all(r["exception_class"] in EXCEPTION_CLASSES for r in recs)
    assert check_records(recs) == []
    for r in recs:
        if r["applicability_class"] in ("M", "C"):
            assert all(r[f].strip() for f in ("owner", "enforcement_point", "evidence", "acceptance_test")), r["id"]


@pytest.mark.parametrize("mutation,msg", [
    (lambda r: r.pop("exception_class"), "exception class"),
    (lambda r: r.update(owner=" "), "owner missing"),
    (lambda r: r.update(acceptance_test=""), "acceptance_test missing"),
    (lambda r: r.update(status="IMPLEMENTED"), "claimed"),
    (lambda r: r.update(compliance_claim="ISO 27001 certified"), "claimed"),
    (lambda r: r.update(clause="A.8.28"), "clause-level"),
])
def test_bad_record_refused(mutation, msg):
    recs = [thaw(r) for r in control_records()]
    target = next(r for r in recs if r["applicability_class"] == "M")
    mutation(target)
    assert any(msg in p for p in check_records(recs))


def test_records_immutable():
    with pytest.raises(TypeError):
        control_records()[0]["exception_class"] = "WAIVABLE"


# ---------------------------------------------------------------- FR-AD-06 routes
@pytest.mark.parametrize("kw", [{}, {"waiver": waiver()}, {"legal": LEGAL},
                                {"waiver": waiver(risk_class="HIGH", second_approver="carol"), "legal": LEGAL}])
def test_non_waivable_has_no_route(kw):
    d = decide(row("NON_WAIVABLE"), **kw)
    assert not d.allowed and d.route == "NONE"


def test_every_non_waivable_row_refuses_a_perfect_waiver():
    for r in control_records():
        if r["exception_class"] == "NON_WAIVABLE":
            assert not decide(r, waiver=waiver()).allowed, r["id"]


def test_waivable_positive_control():
    d = decide(row("WAIVABLE"), waiver=waiver())
    assert d.allowed and d.route == "WAIVER"


@pytest.mark.parametrize("over,msg", [
    ({"release_digest": "sha256:" + "c" * 64}, "another release"),
    ({"scope_digest": "sha256:" + "d" * 64}, "scope changed"),
    ({"expires_at": (NOW - timedelta(seconds=1)).isoformat()}, "expired"),
    ({"approver": "alice"}, "own waiver"),
    ({"risk_class": "HIGH"}, "second"),
    ({"risk_class": "HIGH", "second_approver": "bob"}, "second"),
    ({"risk_class": "HIGH", "second_approver": "alice"}, "second"),
    ({"compensating_controls": []}, "incomplete"),
    ({"reason": ""}, "incomplete"),
])
def test_waiver_conditions(over, msg):
    d = decide(row("WAIVABLE"), waiver=waiver(**over))
    assert not d.allowed and msg in d.reason


def test_high_risk_with_distinct_second_approver_allowed():
    assert decide(row("WAIVABLE"), waiver=waiver(risk_class="HIGH", second_approver="carol")).allowed


def test_no_waiver_blocks():
    assert not decide(row("WAIVABLE")).allowed


def test_legal_only_by_legal_record():
    r = row("LEGAL")
    assert not decide(r, waiver=waiver()).allowed                      # a waiver is never a legal exception
    assert decide(r, legal=LEGAL).allowed
    assert not decide(r, legal={**LEGAL, "authority": ""}).allowed
    assert not decide(r, legal={**LEGAL, "expires_at": (NOW - timedelta(days=1)).isoformat()}).allowed


def test_legal_else_waivable_needs_recorded_authority_fact():
    r = row("LEGAL_ELSE_WAIVABLE")
    assert not decide(r, waiver=waiver()).allowed                      # unknown: blocks, never guessed
    assert decide(r, waiver=waiver(), authority_applies=False).allowed
    assert not decide(r, waiver=waiver(), authority_applies=True).allowed
    assert decide(r, legal=LEGAL, authority_applies=True).allowed


def test_row_without_class_blocks():
    r = thaw(row("WAIVABLE"))
    r.pop("exception_class")
    assert not decide(freeze(r), waiver=waiver()).allowed
