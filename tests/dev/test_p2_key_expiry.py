"""V-TB-05: a person's key counts until the time its register entry names, in every register and at the owner's command that makes one.
(The evaluation protocol's own cases, dates included, are in test_owner_protocol.py.)"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from asmh.core.api import PolicyDenied, ValidationError, key_counts
from asmh.evals.reviewers import ReviewerRegister, ReviewerTrust
from asmh.verify.api import QaSignerRegister, register_entry
from tests.dev import test_integration_flow as IF
from tests.dev.owner_signing import owner_key
from tests.dev.test_reviewer_credentials import _cli

PAST, FUTURE = ((datetime.now(timezone.utc) + timedelta(days=d)).strftime("%Y-%m-%dT%H:%M:%SZ") for d in (-1, 30))
UNREADABLE = ("2027-01-01", "never", "", None, 4102444800, "2027-13-01T00:00:00Z", "2027-01-01T00:00:00+05:30")


def qa(**over):
    return {**register_entry(IF._qa_key()[1], IF.QA_HUMAN["id"], use="QUALIFIED", registered_by="owner", now="2026-12-13T10:00:00Z"), **over}


def test_a_qa_signer_counts_until_its_time():
    for entry, counts in ((qa(), True), (qa(expires_at=FUTURE), True), (qa(expires_at=PAST), False)):
        assert (QaSignerRegister([entry]).active(entry["identity"], entry["key_id"]) is not None) is counts
    for bad in UNREADABLE:
        with pytest.raises(ValidationError, match="expires_at"):
            QaSignerRegister([qa(expires_at=bad)])


def test_a_reviewer_counts_until_their_time():
    entry = owner_key()[0]
    for more, counts in (({}, True), ({"expires_at": FUTURE}, True), ({"expires_at": PAST}, False)):
        reg = ReviewerRegister([{**entry, **more}])
        assert (reg.active(entry["identity"], "OWNER_APPROVER") is not None) is counts, more
    for bad in UNREADABLE:
        with pytest.raises((PolicyDenied, ValidationError), match="expires_at"):
            ReviewerRegister([{**entry, "expires_at": bad}])


def test_the_end_itself_is_past():
    end = datetime(2027, 1, 1, tzinfo=timezone.utc)
    entry = {"status": "ACTIVE", "expires_at": "2027-01-01T00:00:00Z"}
    assert key_counts(entry, end - timedelta(seconds=1)) and not key_counts(entry, end)
    assert not key_counts({**entry, "status": "REVOKED"}, end - timedelta(days=9))


def test_the_command_that_makes_a_key_writes_its_end(tmp_path, capsys):
    cli = _cli()
    make = ["provision", "--role", "OWNER_APPROVER", "--identity", "synthetic-owner-2", "--credential-file"]
    assert cli.main([*make, str(tmp_path / "a"), "--expires-at", FUTURE]) == 0
    entry = json.loads(capsys.readouterr().out)
    assert entry["expires_at"] == FUTURE and ReviewerTrust(ReviewerRegister([entry]))
    assert cli.main([*make, str(tmp_path / "b"), "--expires-at", "next year"]) != 0 and not (tmp_path / "b").exists()      # no key without a good time
