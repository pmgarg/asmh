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
    d = decide(row("NON_WAIVABLE"), records=Records(), **kw)
    assert not d.allowed and d.route == "NONE"


def test_every_non_waivable_row_refuses_a_perfect_waiver():
    for r in control_records():
        if r["exception_class"] == "NON_WAIVABLE":
            assert not decide(r, waiver=waiver(), records=Records()).allowed, r["id"]


class Records:
    """Trusted records fake: assessed risk per (control, scope), role directory, legal register (IR16)."""

    def __init__(self, risk="MEDIUM", roles=None, applies=None, permits=True):
        self.risk, self.applies, self.permits = risk, applies, permits
        self.role_map = roles if roles is not None else {"bob": {"waiver_approver"}, "carol": {"risk_owner"}}

    def assessed_risk(self, control_id, scope_digest):
        return self.risk if scope_digest == SCOPE else None

    def roles(self, identity):
        return frozenset(self.role_map.get(identity, ()))

    def authority_applies(self, control_id):
        return self.applies

    def authority_permits(self, authority, control_id, legal_basis_ref):
        return self.permits


def test_waivable_positive_control():
    d = decide(row("WAIVABLE"), waiver=waiver(), records=Records())
    assert d.allowed and d.route == "WAIVER" and d.structurally_valid and d.authoritative


def test_structurally_valid_waiver_without_records_is_not_permission():
    d = decide(row("WAIVABLE"), waiver=waiver())
    assert not d.allowed and d.structurally_valid and not d.authoritative and "not authoritative" in d.reason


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
    ({"risk_class": "NEGLIGIBLE"}, "unknown risk class"),
    ({"risk_class": "low"}, "unknown risk class"),
])
def test_waiver_conditions(over, msg):
    d = decide(row("WAIVABLE"), waiver=waiver(**over), records=Records())
    assert not d.allowed and msg in d.reason and not d.structurally_valid


@pytest.mark.parametrize("rec,w,msg", [
    (Records(risk="HIGH"), {}, "downgrade refused"),                                   # stated MEDIUM, assessed HIGH
    (Records(risk="HIGH"), {"risk_class": "LOW"}, "downgrade refused"),
    (Records(risk=None), {}, "no recorded risk assessment"),
    (Records(risk="BOGUS"), {}, "no recorded risk assessment"),                       # unknown assessed class
    (Records(risk="LOW"), {}, "differs from the recorded assessment"),
    (Records(roles={}), {}, "waiver_approver"),                                       # approver has no authority
    (Records(roles={"bob": {"risk_owner"}}), {}, "waiver_approver"),
    (Records(risk="HIGH", roles={"bob": {"waiver_approver"}}),
     {"risk_class": "HIGH", "second_approver": "carol"}, "risk_owner"),             # second approver lacks role
])
def test_waiver_checked_against_trusted_records(rec, w, msg):
    d = decide(row("WAIVABLE"), waiver=waiver(**w), records=rec)
    assert not d.allowed and msg in d.reason and d.structurally_valid and d.authoritative


def test_waiver_scope_must_match_the_assessment_scope():
    class Other(Records):
        def assessed_risk(self, control_id, scope_digest):
            return None
    assert not decide(row("WAIVABLE"), waiver=waiver(), records=Other()).allowed


def test_high_risk_with_distinct_second_approver_allowed():
    d = decide(row("WAIVABLE"), waiver=waiver(risk_class="HIGH", second_approver="carol"), records=Records(risk="HIGH"))
    assert d.allowed


def test_no_waiver_blocks():
    assert not decide(row("WAIVABLE"), records=Records()).allowed


def test_legal_only_by_legal_record_and_register():
    r = row("LEGAL")
    assert not decide(r, waiver=waiver(), records=Records()).allowed     # a waiver is never a legal exception
    assert decide(r, legal=LEGAL, records=Records()).allowed              # positive control
    assert not decide(r, legal={**LEGAL, "authority": ""}, records=Records()).allowed
    assert not decide(r, legal={**LEGAL, "expires_at": (NOW - timedelta(days=1)).isoformat()},
                      records=Records()).allowed


def test_legal_fields_alone_do_not_establish_permission():
    r = row("LEGAL")
    d = decide(r, legal=LEGAL)                                            # no records: structural only
    assert not d.allowed and d.structurally_valid and not d.authoritative
    d = decide(r, legal=LEGAL, records=Records(permits=False))           # register has no such decision
    assert not d.allowed and "does not show" in d.reason and d.authoritative


def test_legal_else_waivable_reads_authority_fact_from_records():
    r = row("LEGAL_ELSE_WAIVABLE")
    assert not decide(r, waiver=waiver()).allowed                          # no records: unknown, blocks
    assert not decide(r, waiver=waiver(), records=Records(applies=None)).allowed
    assert decide(r, waiver=waiver(), records=Records(applies=False)).allowed
    assert not decide(r, waiver=waiver(), records=Records(applies=True)).allowed
    assert decide(r, legal=LEGAL, records=Records(applies=True)).allowed
    assert not decide(r, legal=LEGAL, records=Records(applies=True, permits=False)).allowed


def test_caller_cannot_assert_authority_fact():
    with pytest.raises(TypeError):
        decide(row("LEGAL_ELSE_WAIVABLE"), waiver=waiver(), authority_applies=False)


def test_row_without_class_blocks():
    r = thaw(row("WAIVABLE"))
    r.pop("exception_class")
    assert not decide(freeze(r), waiver=waiver(), records=Records()).allowed
