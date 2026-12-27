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
