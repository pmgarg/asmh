"""Phase 7, P7-IR06 and CR-0191 point 4: the platform grant is given and taken back in the signed register of platform administrators."""
from __future__ import annotations

import copy
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from asmh.core.api import PolicyDenied, ValidationError, new_id
from asmh.core.store import InMemoryStateStore
from asmh.evals import platform_grants as PG
from asmh.evals.reviewers import INDEPENDENT_VERIFIER, ReviewerRegister, ReviewerTrust
from tests.dev.owner_signing import owner_key
from tests.dev.test_p7_organisation import ADA, OLA, ORG, OTHER, PEOPLE, POLICY, Plane

NOW = datetime(2027, 1, 30, 12, tzinfo=timezone.utc)
OWNER, SECOND = owner_key("olivia-owner"), owner_key("omar-owner")
REGISTER = ReviewerRegister([{**OWNER[0], "person": "Olivia"}, {**SECOND[0], "person": "Omar"}])
TRUST = ReviewerTrust(REGISTER)


def order(doc, action, who=ADA["id"], person="Ada", key=OWNER, days=90, now=NOW, trust=TRUST, **change):
    body = {**PG.new_order(doc, action=action, identity=who, person=person, reason="sets up the customers", credential=key[1], days=days, now=now), **change}
    return PG.signed(doc, body, key[1], lambda text: PG.phrase_of(body), trust)


def held(doc, trust=TRUST, now=NOW):
    return set(PG.holders(doc, trust, now))


def test_a_grant_is_given_ends_and_is_taken_back_by_a_signed_order():
    one = order(None, PG.GRANT)
    assert held(one) == {ADA["id"]} and held(one, now=NOW + timedelta(days=90)) == set() and held(one, now=NOW - timedelta(seconds=1)) == set()
    two = order(one, PG.REVOKE)
    assert held(two) == set()
    three = order(two, PG.GRANT, now=NOW + timedelta(days=1))                              # given again by another order
    assert held(three, now=NOW + timedelta(days=2)) == {ADA["id"]}


def test_a_grant_ends_with_the_key_that_signed_it_and_a_revocation_outlives_it():
    gone = ReviewerTrust(REGISTER.revoke(OWNER[0]["key_id"], "lost"))
    one = order(None, PG.GRANT)
    assert held(one, gone) == set()
    both = order(order(one, PG.REVOKE), PG.GRANT, who="sam@example.test", person="Sam", key=SECOND)
    assert held(both, gone) == held(both) == {"sam@example.test"}


def tampered(doc, what):
    d = copy.deepcopy(doc)
    a, b = d["orders"][0], d["orders"][-1]
    if what == "left out":
        d["orders"].pop(0)
    elif what == "last one renumbered":
        d["orders"] = [{**b, "body": {**b["body"], "number": 1, "previous": None}}]
    elif what == "exchanged":
        d["orders"].reverse()
    elif what == "another person":
        a["body"]["identity"] = "eve@example.test"
    elif what == "longer":
        a["body"]["expires_at"] = "2027-12-30T12:00:00Z"
    elif what == "unsigned":
        b["signature"] = ""
    elif what == "another's signature":
        b["signature"] = a["signature"]
    elif what == "a field more":
        b["body"]["note"] = "x"
    return d


@pytest.mark.parametrize("what", ["left out", "last one renumbered", "exchanged", "another person", "longer", "unsigned", "another's signature", "a field more"])
def test_a_file_that_was_changed_gives_nobody_the_grant(what):
    doc = order(order(None, PG.GRANT), PG.GRANT, who="sam@example.test", person="Sam")
    with pytest.raises((PolicyDenied, ValidationError)):
        held(tampered(doc, what))
    source = PG.PlatformAdministrators(lambda: json.dumps(tampered(doc, what)), lambda: TRUST, lambda: NOW)
    assert not source(ADA["id"]) and "nobody holds the grant" in source.problem()


@pytest.mark.parametrize("who, person", [("olivia-owner", "Ada"), ("Olivia-Owner ", "Ada"), (ADA["id"], "olivia")])
def test_nobody_gives_the_grant_to_themselves(who, person):
    with pytest.raises(PolicyDenied, match="about themselves"):
        order(None, PG.GRANT, who=who, person=person)
    assert held(order(None, PG.GRANT, who="olivia-owner", person="Olivia", key=SECOND)) == {"olivia-owner"}


def test_only_a_registered_owner_signs_an_order_and_it_ends_within_a_year():
    with pytest.raises(PolicyDenied, match="an owner orders this"):
        order(None, PG.GRANT, key=owner_key("vera", INDEPENDENT_VERIFIER))
    with pytest.raises(PolicyDenied, match="knows as an owner"):
        order(None, PG.GRANT, key=owner_key("stranger"))
    for days in (None, 0, 367):
        with pytest.raises(ValidationError):
            order(None, PG.GRANT, days=days)
    body = PG.new_order(None, action=PG.GRANT, identity="x", person="y", reason="z", credential=OWNER[1], days=1)
    with pytest.raises(PolicyDenied, match="did not confirm"):
        PG.signed(None, body, OWNER[1], lambda text: "yes", TRUST)


def test_the_plane_asks_the_signed_register_at_every_use_and_no_role_in_a_list_stands_in(phase7_data):
    """P7-IR06: who begins an organisation. An order on the branch holds from the next use on; without the file nobody holds the grant, and an
    unreadable one is said and stops nothing else."""
    p, branch = Plane(InMemoryStateStore()), {"file": None}

    def read():
        if isinstance(branch["file"], Exception):
            raise branch["file"]
        return None if branch["file"] is None else json.dumps(branch["file"])
    d = PG.plane_directory(PEOPLE.principals, lambda: TRUST, read, lambda: p.now)           # ADA has platform_admin written in the list
    p.orgs.directory = d
    p.eng.platform_person = d.is_platform_person
    with pytest.raises(PolicyDenied, match="has no platform grant"):
        p.ask("POLICY", POLICY)
    branch["file"] = order(None, PG.GRANT)
    assert d.is_platform_person(ADA["id"]) and not d.is_platform_person(OLA["id"])
    p.ask("POLICY", POLICY)
    c = p.ask("POLICY", {**POLICY, "approved_tools": ["read_file"]}, org=OTHER)
    branch["file"] = order(branch["file"], PG.REVOKE)                                       # taken back between the proposal and its use
    with pytest.raises(PolicyDenied, match="not of the organisation"):
        p.ask("PERSON", {"person": OLA["id"], "member": True}, org=ORG)
    with pytest.raises(PolicyDenied):
        p.say(c["approval"])
    another = new_id("prj")
    p.put("project", another, "IMPLEMENTATION", {}, project=another)
    branch["file"] = OSError("no way to the branch")
    with pytest.raises(PolicyDenied, match="cannot be used, so nobody holds the grant: no way"):
        p.ask("POLICY", POLICY, org=another)
    assert d.human_roles(OLA["id"]) == {"owner"}


def test_the_owners_tool_writes_the_next_order(tmp_path):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
    import reviewer_cli as cli
    reg = tmp_path / "register.json"
    reg.write_text(json.dumps(REGISTER.dump()))
    base = ["--identity", ADA["id"], "--person", "Ada", "--reason", "r", "--register", str(reg), "--credential-file", str(OWNER[2])]
    one, two = tmp_path / "1.json", tmp_path / "2.json"
    for argv in (["--grant", "--days", "30", "--out", str(one)], ["--revoke", "--file", str(one), "--out", str(two)]):
        assert cli.main(["platform-administrator", *base, *argv], confirm=lambda text: text.rstrip().splitlines()[-1].removeprefix("Type exactly: ")) in (0, None)
    now = datetime.now(timezone.utc) + timedelta(minutes=1)
    assert held(json.loads(one.read_text()), now=now) == {ADA["id"]} and held(json.loads(two.read_text()), now=now) == set()
