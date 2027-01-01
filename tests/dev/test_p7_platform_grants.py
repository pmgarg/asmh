"""Phase 7, P7-IR06 and CR-0191 point 4: the platform grant is given and taken back in the signed register of platform administrators."""
from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from asmh.core.api import PolicyDenied, ValidationError, new_id
from asmh.core.store import InMemoryStateStore
from asmh.evals import platform_grants as PG
from asmh.evals.reviewers import INDEPENDENT_VERIFIER, LABELLER, ReviewerRegister, ReviewerTrust
from asmh.security.api import GovernanceHead
from tests.dev.owner_signing import owner_key
from tests.dev.test_p7_organisation import ADA, OLA, ORG, OTHER, PEOPLE, POLICY, Plane

NOW = datetime(2027, 1, 30, 12, tzinfo=timezone.utc)
OWNER, SECOND = owner_key("olivia-owner"), owner_key("omar-owner")
SAM = "sam@example.test"


def known(identity, person, role=LABELLER):
    """A register entry of somebody who signs nothing here: it says which person the identity is."""
    return {**owner_key(identity, role)[0], "person": person}


ENTRIES = [{**OWNER[0], "person": "Olivia"}, {**SECOND[0], "person": "Omar"}, known(ADA["id"], "Ada"), known(SAM, "Sam"), known("olivia-labels", "Olivia")]
REGISTER = ReviewerRegister(ENTRIES)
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
    both = order(order(one, PG.REVOKE), PG.GRANT, who=SAM, person="Sam", key=SECOND)
    assert held(both, gone) == held(both) == {SAM}


def plane(tmp_path, doc, register=lambda: REGISTER, clock=lambda: NOW):
    def head():
        d = doc()
        return {PG.FILE: None if d is None else json.dumps(d), PG.REGISTER: json.dumps(register().dump())}
    return PG.PlatformAdministrators(head, tmp_path / "state" / "seen.json", clock)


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
def test_a_file_that_was_changed_gives_nobody_the_grant(what, tmp_path):
    doc = order(order(None, PG.GRANT), PG.GRANT, who=SAM, person="Sam")
    with pytest.raises((PolicyDenied, ValidationError)):
        held(tampered(doc, what))
    source = plane(tmp_path, lambda: tampered(doc, what))
    assert not source(ADA["id"]) and "nobody holds the grant" in source.problem()


@pytest.mark.parametrize("who, person", [
    ("olivia-owner", "Ada"), ("Olivia-Owner ", "Ada"), ("olivia-labels", "Ada"), ("olivia-labels", "Olivia"), ("olivia-second-key", "Ada"), ("olivia", "Ada")])
def test_nobody_gives_the_grant_to_themselves_whatever_name_they_write(who, person):
    """Fourth review, finding 2: an owner with two registered identities names the second one and another person. The register says who it is, an ended key too."""
    trust = ReviewerTrust(ReviewerRegister([*ENTRIES, {**known("olivia-second-key", "Olivia"), "status": "REVOKED"}]))
    with pytest.raises(PolicyDenied, match="about themselves"):
        order(None, PG.GRANT, who=who, person=person, trust=trust)
    assert held(order(None, PG.GRANT, who="olivia-owner", person="Olivia", key=SECOND)) == {"olivia-owner"}


def test_a_self_grant_signed_past_the_tool_does_not_count_and_the_other_orders_do(tmp_path):
    def raw(doc, who, person, key):                                                        # what somebody writes with the key alone
        body = PG.new_order(doc, action=PG.GRANT, identity=who, person=person, reason="r", credential=key[1], days=9, now=NOW)
        return {"format": PG.FORMAT, "orders": [*(doc["orders"] if doc else []), {"body": body, "signature": key[1].sign(body)}]}
    doc = raw(order(None, PG.GRANT), "olivia-labels", "Ada", OWNER)
    source = plane(tmp_path, lambda: doc)
    assert source(ADA["id"]) and not source("olivia-labels") and "olivia-labels is the same person" in source.problem()


def test_two_names_become_one_person_when_the_register_says_so_later():
    doc = order(None, PG.GRANT)
    joined = ReviewerTrust(ReviewerRegister([*ENTRIES, known("ada-and-olivia", "Ada"), known("ada-and-olivia", "Olivia", "EXPERT")]))
    assert held(doc) == {ADA["id"]} and held(doc, joined) == set()                          # Ada, known by another key as Olivia


@pytest.mark.parametrize("entries, who, why", [
    (ENTRIES, "new@example.test", "does not say which person new@example.test is"),
    ([OWNER[0], *ENTRIES[1:]], ADA["id"], "does not say which person olivia-owner is"),
    (ENTRIES, SAM, "is not Ada by the register")])
def test_who_the_people_are_is_shown_by_the_register_or_there_is_no_grant(entries, who, why):
    if entries[0] is OWNER[0]:
        entries = [e for e in entries if e["identity"] != "olivia-labels"]
    with pytest.raises(PolicyDenied, match=why):
        order(None, PG.GRANT, who=who, trust=ReviewerTrust(ReviewerRegister([{k: v for k, v in e.items() if k != "person" or e is not OWNER[0]} for e in entries])))


def test_a_revocation_ends_the_grant_under_every_name_of_the_person():
    trust = ReviewerTrust(ReviewerRegister([*ENTRIES, known("ada-at-home", "Ada")]))
    doc = order(None, PG.GRANT, trust=trust)
    assert held(order(doc, PG.REVOKE, who="ada-at-home", trust=trust), trust) == set()
    assert held(order(doc, PG.GRANT, who="ada-at-home", trust=trust), trust) == {"ada-at-home"}         # one person, one grant: the last one


def test_an_older_valid_register_brings_no_revoked_grant_back(tmp_path):
    """Fourth review: an older copy holds together and would restore the grant. The plane knows how far the chain went, also after a restart."""
    one = order(None, PG.GRANT)
    two = order(one, PG.REVOKE)
    other = order(one, PG.GRANT, who=SAM, person="Sam")                                    # as long as `two`, and another history
    now = {"doc": one}
    source = plane(tmp_path, lambda: now["doc"])
    assert source(ADA["id"])
    now["doc"] = two
    assert not source(ADA["id"]) and source.problem() is None
    for doc in (one, None, other):
        now["doc"] = doc
        for s in (source, plane(tmp_path, lambda: now["doc"])):
            assert not s(ADA["id"]) and not s(SAM) and "older or an exchanged one" in s.problem()
    now["doc"] = order(two, PG.GRANT, who=SAM, person="Sam")
    assert source(SAM) and not source(ADA["id"])
    for damaged in ("{", "", "[]", "null", "{}", '{"number": "2", "digest": null}'):
        (tmp_path / "state" / "seen.json").write_text(damaged)
        assert not source(SAM) and "nobody holds the grant" in source.problem(), damaged


def git(d, *a):
    env = {**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null", **{f"GIT_{w}_{k}": v for w in ("AUTHOR", "COMMITTER") for k, v in (("NAME", "o"), ("EMAIL", "o@example.test"))}}
    return subprocess.run(["git", "-C", str(d), *a], check=True, capture_output=True, text=True, env=env).stdout.strip()


def test_the_plane_reads_the_head_of_the_branch_and_no_branch_that_was_put_back(tmp_path):
    repo, ref, t = tmp_path / "governance", "refs/heads/governance/controls", {"now": 0.0}
    repo.mkdir()
    git(repo, "init", "-q", "-b", "governance/controls")

    def commit(doc, register=REGISTER):
        for f, d in ((PG.FILE, doc), (PG.REGISTER, register.dump())):
            (repo / f).parent.mkdir(parents=True, exist_ok=True)
            if d is not None:
                (repo / f).write_text(json.dumps(d))
        git(repo, "add", "-A")
        git(repo, "commit", "-q", "--allow-empty", "-m", "x")
        t["now"] += 60
        return git(repo, "rev-parse", "HEAD")
    def reader():
        return PG.PlatformAdministrators(GovernanceHead(repo.as_uri(), ref, tmp_path / "s" / "branch", (PG.FILE, PG.REGISTER), clock=lambda: t["now"]), tmp_path / "s" / "seen.json", lambda: NOW)
    source = reader()
    commit(None)
    assert not source(ADA["id"]) and source.problem() is None                               # no file is no grant, and nothing is wrong
    one = order(None, PG.GRANT)
    given = commit(one)
    assert source(ADA["id"])
    commit(one, REGISTER.revoke(OWNER[0]["key_id"], "lost"))                                # the owner's key ends: the register counts as it is at the same head
    assert not source(ADA["id"])
    git(repo, "reset", "-q", "--hard", given)                                               # the branch is put back: this file was valid once
    t["now"] += 60
    for s in (source, reader()):
        assert not s(ADA["id"]) and "the branch was put back" in s.problem()
    git(repo, "reset", "-q", "--hard", "ORIG_HEAD")
    commit(order(one, PG.GRANT, key=SECOND), REGISTER)
    assert source(ADA["id"])
    d = PG.plane_directory(PEOPLE.principals, repo.as_uri(), ref, tmp_path / "another plane", lambda: NOW)
    assert d.is_platform_person(ADA["id"]) and not d.is_platform_person(OLA["id"])
    repo.rename(tmp_path / "away")
    assert source(ADA["id"])                                                                # the same request: the head was confirmed within the last seconds
    t["now"] += 60
    assert not source(ADA["id"]) and "nobody holds the grant" in source.problem()           # nobody confirms the head: no grant


def test_only_a_registered_owner_signs_an_order_and_it_ends_within_a_year():
    with pytest.raises(PolicyDenied, match="an owner orders this"):
        order(None, PG.GRANT, key=owner_key("vera", INDEPENDENT_VERIFIER))
    with pytest.raises(PolicyDenied, match="knows as an owner"):
        order(None, PG.GRANT, key=owner_key("stranger"))
    for days in (None, 0, 367):
        with pytest.raises(ValidationError):
            order(None, PG.GRANT, days=days)
    body = PG.new_order(None, action=PG.GRANT, identity=ADA["id"], person="Ada", reason="z", credential=OWNER[1], days=1)
    with pytest.raises(PolicyDenied, match="did not confirm"):
        PG.signed(None, body, OWNER[1], lambda text: "yes", TRUST)


def test_the_plane_asks_the_signed_register_at_every_use_and_no_role_in_a_list_stands_in(phase7_data, tmp_path):
    """P7-IR06: who begins an organisation. An order on the branch holds from the next use on; without the file nobody holds the grant, and an
    unreadable one is said and stops nothing else."""
    p, branch = Plane(InMemoryStateStore()), {"file": None}

    def file():
        if isinstance(branch["file"], Exception):
            raise branch["file"]
        return branch["file"]
    from asmh.policy.api import Directory
    d = Directory(PEOPLE.principals, platform=plane(tmp_path, file, clock=lambda: p.now))     # ADA has platform_admin written in the list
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
