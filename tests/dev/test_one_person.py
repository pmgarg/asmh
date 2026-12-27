"""Kind 17 of the avoid list (V-YB-03; FR-POL-06, SEC-12): one table for persons, roles, spelling, end date and revocation over the
shared functions `one_person`, `named_in` and `key_counts`, and over every place that asks whether two people are different."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from asmh.core.api import PolicyDenied, ValidationError, named_in, key_counts, one_person
from asmh.evals.reviewers import BUILDER_IDENTITIES, ROLES, ReviewerRegister
from tests.dev.owner_signing import owner_key

SAME = ["Neha Security", "neha security", " Neha  Security ", "NehaSecurity", "human:neha security", "Neha\u00a0Security", "Neha\u200b Security",
        "\uff2eeha Security", "NEHA SECURITY\n"]
OTHER = ["Neha", "Neha Security 2", "service:neha security", "Security Neha", "olivia"]
NOBODY = [None, "", "  ", "\u200b"]


@pytest.mark.parametrize("name", SAME)
def test_every_spelling_is_one_person(name):
    assert one_person(name) == "nehasecurity" and named_in(name, ["x", "Neha Security"]) and named_in("Neha Security", [name])


@pytest.mark.parametrize("name", OTHER + NOBODY)
def test_another_name_and_nobody_are_not_that_person(name):
    assert not named_in(name, ["Neha Security", None, ""])


NOW = datetime(2027, 1, 10, tzinfo=timezone.utc)


@pytest.mark.parametrize("entry, counts", [
    ({"status": "ACTIVE"}, True), ({"status": "ACTIVE", "expires_at": "2027-01-11T00:00:00Z"}, True),
    ({"status": "ACTIVE", "expires_at": "2027-01-10T00:00:00Z"}, False), ({"status": "ACTIVE", "expires_at": "2026-01-10T00:00:00Z"}, False),
    ({"status": "ACTIVE", "expires_at": "soon"}, False), ({"status": "ACTIVE", "expires_at": ""}, False), ({"status": "ACTIVE", "expires_at": 1}, False),
    ({"status": "REVOKED"}, False), ({"status": "REVOKED", "expires_at": "2028-01-10T00:00:00Z"}, False), ({}, False), ({"status": "active"}, False)])
def test_a_key_counts_only_while_active_and_before_its_end(entry, counts):
    assert key_counts(entry, NOW) is counts


# ------------------------------------------------------------------------------------------------ the register
def _entry(identity, role, **more):
    return {**owner_key("one-person", role)[0], "identity": identity, "role": role, **more}


APART = [("RELEVANCE_REVIEWER", "HELDOUT_TASK_AUTHOR"), ("INDEPENDENT_VERIFIER", "HELDOUT_TASK_AUTHOR"), ("INDEPENDENT_VERIFIER", "EVALUATION_SERVICE"),
         ("OWNER_APPROVER", "EVALUATION_SERVICE"), ("OWNER_APPROVER", "INDEPENDENT_VERIFIER"),
         ("OWNER_APPROVER", "SECURITY_APPROVER"), ("SECURITY_APPROVER", "EVALUATION_SERVICE")]


@pytest.mark.parametrize("one, two", APART)
@pytest.mark.parametrize("name", SAME)
def test_two_roles_that_are_apart_never_go_to_one_person(one, two, name):
    a, b = _entry("Neha Security", one), _entry(name, two)
    with pytest.raises(ValidationError, match="conflicting roles"):
        ReviewerRegister([a, b])
    ReviewerRegister([a, {**b, "identity": "Security Neha"}])
    revoked = ReviewerRegister([a, {**b, "status": "REVOKED"}])                           # who gave a key back may take the other role
    assert revoked.active(name, two) is None


@pytest.mark.parametrize("two", [r for r in ROLES if r != "OWNER_APPROVER"])
def test_an_expired_key_still_keeps_the_roles_apart(two):
    """An end date can be moved by a later register; only a revocation frees the person."""
    past = (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    entries = [_entry("olivia", "OWNER_APPROVER"), _entry("Olivia ", two, expires_at=past)]
    if ("OWNER_APPROVER", two) in APART:
        with pytest.raises(ValidationError, match="conflicting roles"):
            ReviewerRegister(entries)
    else:
        assert ReviewerRegister(entries).active("Olivia ", two) is None


def test_one_person_has_one_active_key_for_a_role():
    a, b = _entry("olivia", "OWNER_APPROVER"), {**owner_key("another-key")[0], "identity": "Olivia "}
    with pytest.raises(ValidationError, match="two ACTIVE"):
        ReviewerRegister([a, b])
    ReviewerRegister([{**a, "status": "REVOKED"}, b])


@pytest.mark.parametrize("role", ROLES)
@pytest.mark.parametrize("name", [*BUILDER_IDENTITIES, "claude ", "Claude", "cla\u200bude", "claude builder".replace(" ", "-") + " "])
def test_a_builder_is_registered_under_no_spelling(role, name):
    with pytest.raises(PolicyDenied, match="builder"):
        ReviewerRegister([_entry(name, role)])


@pytest.mark.parametrize("name", ["asmh-eval-operator", "ASMH-Eval-Operator ", "asmh-evaluation-service", " Asmh-Evaluation-Service"])
def test_a_service_is_no_owner_under_any_spelling(name):
    with pytest.raises(PolicyDenied, match="human"):
        ReviewerRegister([_entry(name, "OWNER_APPROVER")])


@pytest.mark.parametrize("name", ["", "  ", "\u200b", None])
def test_nobody_is_registered(name):
    with pytest.raises(ValidationError):
        ReviewerRegister([_entry(name, "OWNER_APPROVER")])


# ------------------------------------------------------------------------------------------------ each place that keeps people apart
def _approval(author, approver):
    from asmh.policy.approvals import Directory, _sod_parties
    assert Directory({approver: {"kind": "human", "roles": ["owner"]}}).is_human(approver)
    return one_person(approver) in _sod_parties({"created_by": {"id": "orchestrator"}, "authors": [author]})


def _protocol(author, approver):
    from asmh.evals import protocol as P
    p = {**P.load_protocol(), "author": author}
    review = SimpleNamespace(verified=True, protocol_digest=P.protocol_digest(p), decision="APPROVED", reviewer=approver, closed_items=())
    try:
        P.run_authorised(p, review, "SLICE-1")
    except PolicyDenied as e:
        return "their own protocol" in str(e)
    except Exception:                                                                   # a later check of the bare protocol
        return False
    return False


def _bundle(author, approver):
    from asmh.policy.bundle import BundleRefused, author_sign
    try:
        author_sign("/nowhere", author=author, reviewer=approver, decision_ref="d", signer=None)
    except BundleRefused as e:
        return "same principal" in str(e)
    except Exception:                                                                   # past the check: no such folder
        return False


def _replacement(author, approver):
    from asmh.verify.qa_signers import independence_problem
    a, b = {"identity": author, "person": "Person A"}, {"identity": approver, "person": "Person B"}
    return independence_problem(a, b) is not None


def _one_human_two_keys(author, approver):
    from asmh.verify.qa_signers import independence_problem
    return independence_problem({"identity": "key-1", "person": author}, {"identity": "key-2", "person": approver}) is not None


@pytest.mark.parametrize("apart", [_approval, _protocol, _bundle, _replacement, _one_human_two_keys], ids=lambda f: f.__name__.strip("_"))
@pytest.mark.parametrize("name", SAME)
def test_an_author_approves_own_work_under_no_spelling(apart, name):
    assert apart("Neha Security", name)
    assert not apart("Neha Security", "olivia")


def test_no_place_compares_people_in_its_own_way():
    """A comparison of an author, a builder or a role holder that is not made with the shared function."""
    import re
    from pathlib import Path
    own = re.compile(r"\.(?:lower|casefold|strip)\(\) (?:not )?in BUILDER|(?:author|reviewer|approver)\w*(?:\"\]|\"\))? == \w*(?:author|reviewer|approver)|\bin (?:\w+\.)?BUILDER_IDENTITIES")
    root = Path(__file__).resolve().parents[2] / "asmh"
    found = [f"{f.relative_to(root)}:{n}: {line.strip()}" for f in sorted(root.rglob("*.py")) for n, line in enumerate(f.read_text(encoding="utf-8").splitlines(), 1)
             if own.search(line)]
    assert found == []


SPELLINGS = ["Olivia", " olivia ", "OLI VIA", "oli\u00a0via", "\uff2flivia"]


@pytest.mark.parametrize("name", SPELLINGS)
def test_an_approval_a_waiver_and_a_threat_model_refuse_their_authors_other_spelling(name):
    from asmh.policy.approvals import _people, _sod_parties
    from asmh.verify import threat_model as T
    record = {"created_by": {"id": "agent-1"}, "authors": ["human:olivia"]}
    assert one_person(name) in _sod_parties(record) and one_person("martin") not in _sod_parties(record)
    assert one_person(name) in _people(["olivia"])
    book = object.__new__(T.ThreatModelRegistry)
    book._log = [T.ThreatModelRecord("art_1", 1, {}, "sha256:0", "human:olivia", None)]
    book.human_roles, book._put = (lambda _i: {"owner"}), (lambda r: r)
    with pytest.raises(PolicyDenied, match="own threat model"):
        book.review("art_1", {"kind": "human", "id": name})
    assert book.review("art_1", {"kind": "human", "id": "martin"}).reviewed_by == "human:martin"


UNSEEN = ["Oli\u200bvia", "Oli\u00advia", "\ufeffOlivia", "Olivia\u2060", "Oli\ufe0fvia", "Oli\u034fvia", "Olivia\u3164", "O\u202elivia", "Oli\u180evia"]


@pytest.mark.parametrize("name", UNSEEN)
def test_a_character_nobody_sees_makes_no_second_person(name):
    """V-ZA-06."""
    assert one_person(name) == "olivia" and one_person(name.replace("O", "").replace("livia", "").replace("li", "").replace("via", "")) == ""


NAMES = [("Ana María Ñúñez", True), ("Оливия", True), ("山田 たろう", True), ("김 철수", True), ("Oʼzbek 2", True), ("प्रतीक", True), ("a-b_c.d", True),
         ("Оlivia", False), ("Oliviа", False), ("\u200b", False), ("\u3164", False), (" ", False), ("", False), (["Olivia"], False), (None, False), (7, False)]


@pytest.mark.parametrize("name,ok", NAMES)
def test_both_registers_take_a_name_that_can_be_told_from_another_and_no_other(name, ok):
    from asmh.core.api import ValidationError
    from asmh.evals.reviewers import ReviewerRegister
    from asmh.verify.qa_signers import QaSignerRegister
    from tests.dev.owner_signing import owner_key
    e = owner_key()[0]
    qa = {**e, "role": "QA", "use": "DEVELOPMENT"}
    for register, entry in ((ReviewerRegister, e), (QaSignerRegister, qa)):
        register([entry])
        for field in ("person", "identity"):
            if ok:
                register([{**entry, field: name}])
            else:
                with pytest.raises(ValidationError, match="is a name, not|mixes the letters of"):
                    register([{**entry, field: name}])


@pytest.mark.parametrize("name", [*SPELLINGS, *UNSEEN])
def test_the_owner_and_the_independent_verifier_are_not_one_identity_in_two_spellings(name):
    from asmh.core.api import ValidationError
    from asmh.evals.reviewers import ReviewerRegister
    from tests.dev.owner_signing import owner_key
    owner, verifier = owner_key("olivia")[0], owner_key("vera", "INDEPENDENT_VERIFIER")[0]
    ReviewerRegister([owner, verifier])
    with pytest.raises(ValidationError, match="conflicting roles"):
        ReviewerRegister([owner, {**verifier, "identity": name}])
