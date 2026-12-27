"""Owner decision EV2-09 (2026-12-27): a paid run takes the evaluation protocol only under the owner's own signed review, bound to its
exact version and to the run's ledger reservation (tests/dev/owner_protocol.py), written by tools/reviewer_cli.py protocol-review.

Trusts: the reviewer register of the protected governance ref. Untrusted: the record. Probes: ABSENT, malformed, ALTERED, another scope,
another version, a signer who is not an active owner."""
from __future__ import annotations

import json
import re
import sys
from datetime import datetime, timedelta, timezone

import pytest

from asmh.core.api import thaw
from asmh.evals.api import load_protocol
from asmh.evals.protocol import PROTOCOL_REVIEW_FORMAT, protocol_digest, protocol_review_body
from tests.dev import owner_protocol as P
from tests.dev.owner_policy import ROOT
from tests.dev.owner_signing import owner_key

sys.path.insert(0, str(ROOT / "tools"))
import reviewer_cli as CLI  # noqa: E402

RUN = "reservation:paid-1"


def stamp(days: float = 0) -> str:
    return (datetime.now(timezone.utc) + timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def protocol_record(*, scope=(RUN,), decision="APPROVED", key=None, protocol=None, **over) -> dict:
    """What the owner's command writes; `over` changes the body before it is signed."""
    _entry, cred, _path = key or owner_key()
    body = {**protocol_review_body(protocol or load_protocol(), reviewer=cred.identity, decision=decision, reviewed_at=stamp(),
                                   decision_ref="test", scope=scope), **over}
    return {"format": PROTOCOL_REVIEW_FORMAT, "body": body, "signer": {"identity": cred.identity, "key_id": cred.key_id},
            "signature": cred.sign(body)}


def register(*entries) -> bytes:
    return json.dumps({"entries": list(entries) or [owner_key()[0]]}).encode()


def read(record, reg=None, run=RUN):
    raw = record if isinstance(record, bytes) else json.dumps(record).encode()
    return P.owner_signed_protocol(run, record=raw, register=reg or register())


def test_the_owners_command_signs_exactly_what_the_paid_run_needs(tmp_path):
    out, shown = tmp_path / "review.json", []

    def confirm(text):
        shown.append(text)
        return re.search(r"Type exactly: (.+)\n", text)[1]
    assert CLI.main(["protocol-review", "--credential-file", str(owner_key()[2]), "--decision", "APPROVED", "--decision-ref", "card",
                     "--scope", RUN, "--out", str(out)], confirm=confirm) == 0
    got = read(out.read_bytes())
    assert got.review.protocol_digest == protocol_digest(load_protocol()) and got.review.scope == (RUN,)
    assert protocol_digest(got.protocol) == protocol_digest(load_protocol())
    assert RUN in shown[0] and protocol_digest(load_protocol()) in shown[0]                     # the person sees what it is for
    assert got.as_report()["key"] == "GOVERNANCE" and got.as_report()["reviewer"] == owner_key()[0]["identity"]


def _altered():
    r = protocol_record(scope=("reservation:other",))
    return {**r, "body": {**r["body"], "scope": [RUN]}}


@pytest.mark.parametrize("record,reg,why", [
    (lambda: b"{", None, "refused"), (lambda: b"[]", None, "refused"), (lambda: b"{}", None, "refused"),
    (lambda: b"[" * 100_000, None, "refused"),
    (lambda: protocol_record(scope=()), None, "but for no paid run"),
    (lambda: protocol_record(scope=("reservation:other",)), None, "is not for reservation:paid-1"),
    (lambda: protocol_record(scope=("",)), None, "list of ledger reservations"),
    (lambda: protocol_record(scope=(RUN,), decision="CHANGES_REQUESTED"), None, "CHANGES_REQUESTED"),
    (lambda: protocol_record(protocol={**thaw(load_protocol()), "version": 99}), None, "another version"),
    (_altered, None, "refused"),
    (lambda: protocol_record(key=owner_key("someone-else")), None, "refused"),
    (lambda: protocol_record(key=owner_key("a-reviewer", "RELEVANCE_REVIEWER")), lambda: register(owner_key("a-reviewer", "RELEVANCE_REVIEWER")[0]), "refused"),
    (protocol_record, lambda: register({**owner_key()[0], "status": "REVOKED"}), "refused"),
    (protocol_record, lambda: register({**owner_key()[0], "expires_at": stamp(-1)}), "expired on"),
    (protocol_record, lambda: register({**owner_key()[0], "expires_at": "next year"}), "expires_at is a time like"),
    (lambda: protocol_record(reviewed_at="1999-01-01T00:00:00Z"), None, "dated 1999-01-01T00:00:00Z"),
    (lambda: protocol_record(reviewed_at=stamp(1)), None, "in the future"), (lambda: protocol_record(reviewed_at="today"), None, "dated today")],
    ids=["cut", "list", "empty", "deep", "no-scope", "other-run", "bad-scope", "not-approved", "other-version", "altered", "unregistered",
         "not-an-owner", "revoked", "expired", "unreadable-expiry", "too-old", "future", "no-time"])
def test_any_other_record_opens_no_paid_run(record, reg, why):
    with pytest.raises(P.OwnerProtocolRefused, match=re.escape(why)):
        read(record(), reg() if reg else None)


def test_without_a_merged_review_the_run_is_refused_and_says_what_to_sign(monkeypatch):
    def absent(root, path):
        raise P.OwnerPolicyRefused(f"no owner's register at {path}")
    monkeypatch.setattr(P, "protected_register", absent)
    with pytest.raises(P.OwnerProtocolRefused, match="protocol-review --scope reservation:paid-1"):
        P.owner_signed_protocol(RUN)


def test_one_review_covers_both_reservations_of_a_pair_or_the_pair_is_refused():
    record = protocol_record(scope=(RUN, f"{RUN}-baseline"))
    kw = {"record": json.dumps(record).encode(), "register": register({**owner_key()[0], "expires_at": stamp(1)})}      # not expired yet
    assert P.owner_signed_protocol(RUN, also=(f"{RUN}-baseline",), **kw).review.scope == (RUN, f"{RUN}-baseline")
    one = json.dumps(protocol_record()).encode()
    with pytest.raises(P.OwnerProtocolRefused, match="is not for reservation:paid-1-baseline"):
        P.owner_signed_protocol(RUN, also=(f"{RUN}-baseline",), record=one, register=register())


def test_every_paid_driver_asks_for_it_before_its_trial_opens():
    import inspect

    from tests.dev import kvm_real_model_trial as K
    from tests.dev import kvm_rm_research_slice as R
    from tests.dev import kvm_rm_slice2_t2 as S
    for of, opens in ((K._drive, "drive_trial(ledger_run"), (R.test_the_research_to_code_slice, "S.drive("),
                      (S.test_the_paired_simdjson_extension_task, "P.drive(")):
        text = inspect.getsource(of)
        assert text.index("owner_signed_protocol(") < text.index(opens) and "protocol=protocol" in text, of
