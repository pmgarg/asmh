"""Two spellings of one name are one person wherever an author must not approve (FR-POL-06, avoid list kind 17). Trust anchors: the approval
record's own requester and authors, the registers. The signature registers have their own tests (test_policy_bundles.py,
test_cr0091_independent_replacement.py)."""
from __future__ import annotations

import pytest

from asmh.core.api import named_in, one_person

SPELLINGS = ["Olivia", " olivia ", "OLI VIA", "oli\u00a0via", "\uff4flivia"]


@pytest.mark.parametrize("name", SPELLINGS)
def test_every_spelling_is_the_same_person_and_another_name_is_not(name):
    assert one_person(name) == "olivia" and named_in(name, ["Martin", "olivia"])
    assert not named_in(name, ["olivier", "human", ""]) and not named_in(name, [])


@pytest.mark.parametrize("name", SPELLINGS)
def test_an_approval_a_waiver_and_a_threat_model_refuse_their_authors_other_spelling(name):
    from asmh.core.api import PolicyDenied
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
