"""CR-0135, FR-OP-08: no customer's or other person's data enters the harness, its evidence or a model's context by the doors of phase 6."""
from __future__ import annotations

import json

import pytest

from asmh.core.api import ValidationError, thaw
from asmh.security.api import has_personal, without_personal
from tests.dev.ops_world import World, alert

HERS = "jane.doe+shop@mail.example.org"


@pytest.mark.parametrize("text", [f"ask {HERS} about it", "call +971 50 123 4567", "call 0044 (20) 7946-0958", "card 4111 1111 1111 1111 refused", "IBAN AE07 0331 2345 6789 0123 456"])
def test_what_has_the_form_of_personal_data_is_found(text):
    assert has_personal(text) and not has_personal(without_personal(text)) and "[left out: personal data]" in without_personal(text)


@pytest.mark.parametrize("text", ["http_5xx_ratio 0.27 at 2026-12-28T19:34:55Z", "rel_01J00000000000000000000001", "sha256:" + "4" * 64, "1735414495123", "pkg:pypi/requests@2.32.3",
                                  "4111 1111 1111 1112 rows", "+12 % in 3 h", "10.0.0.12:8080"])
def test_what_an_alert_or_a_scan_normally_says_stays(text):
    assert without_personal(text) == text


def everything(w):
    with w.store.read() as u:
        return json.dumps([thaw(p.data) for p in u.projections.list()], default=str)


def test_an_alert_brings_its_fault_and_not_the_people_it_was_about(phase6_data):
    w = World()
    got = w.ops.ingest_alert(w.prj, alert(w.clock, labels={"customer_name": "Jane Doe", "route": f"/orders?mail={HERS}", "affected_users": "3"}, value=f"{HERS}: timeout"))
    said = everything(w)
    assert got.incident_id and "[left out: personal data]: timeout" in said
    assert HERS not in said and "Jane Doe" not in said


def test_a_reported_vulnerability_never_names_who_reported_it(phase6_data):
    w = World()
    w.ops.report_vulnerability(w.prj, reporter=f"Jane Doe <{HERS}>", summary="sums can be read by another user", severity="HIGH")
    said = everything(w)
    assert "sums can be read" in said and HERS not in said and "Jane Doe" not in said
    for bad in ({"summary": f"sums can be read, write to {HERS}"}, {"components": [HERS]}):
        with pytest.raises(ValidationError, match="no person's data is kept here"):
            w.ops.report_vulnerability(w.prj, **{"reporter": "a user", "summary": "sums can be read", "severity": "HIGH", **bad})
