"""FR-POL-06 for a release (the L08 request of the RELEASE approval): AT-FR-POL-06, its author, reviewer and approver are distinct."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from asmh.core.api import InMemoryStateStore, PreconditionFailed, ReadView, projection
from asmh.policy.approvals import ApprovalGuards, Directory, request_payload
from asmh.release.people import makers

P, OTHER = "prj_01J00000000000000000000001", "prj_01J00000000000000000000002"
M = {"project_id": P, "merges": ["int_1", "int_2"], "source_commit": "9" * 40}
PEOPLE = {n: {"kind": "human", "roles": ["owner", "reviewer"]} for n in ("olivia", "mark", "rita", "sam", "tess", "uma", "vera")}


def human(name):
    return {"kind": "human", "id": name}


def records(**changes):
    r = {("record:merge_request", "mr1"): {"intent": "int_1", "task": "t1", "requested_commit": "1" * 40, "integration": {"commit": "3" * 40}},
         ("record:merge_request", "mr2"): {"intent": "int_2", "task": "t2", "requested_commit": "2" * 40, "integration": None},
         ("record:merge_request", "mr3"): {"intent": "int_3", "task": "t3", "requested_commit": "7" * 40},
         ("execution_run", "run_a"): {"task_id": "t1"}, ("execution_run", "run_b"): {"task_id": "t1"}, ("execution_run", "run_c"): {"task_id": "t2"}, ("execution_run", "run_d"): {"task_id": "t3"},
         ("record:judged_review", "jr1"): {"commit": "3" * 40, "decided_by": human("mark"), "superseded": [{"decided_by": human("tess")}]},
         ("record:judged_review", "jr2"): {"commit": "7" * 40, "decided_by": human("olivia")},
         ("record:judged_review", "jr3"): {"commit": "9" * 40, "status": "OPEN"},
         ("approval", "a1"): {"kind": "REVIEW", "subject": {"type": "merge_request", "id": "mr2"}, "approver": human("rita")},
         ("approval", "a2"): {"kind": "REVIEW", "subject": {"type": "judged_review", "id": "jr3"}, "approver": human("sam")},
         ("approval", "a3"): {"kind": "REVIEW", "subject": {"type": "merge_request", "id": "mr3"}, "approver": human("olivia")},
         ("approval", "a4"): {"kind": "SPEC", "subject": {"type": "merge_request", "id": "mr2"}, "approver": human("olivia")},
         ("approval", "a5"): {"kind": "REVIEW", "subject": {"type": "merge_request", "id": "mr2"}, "approver": human("uma"), "project_id": OTHER},
         ("record:sign_in_review_request", "s1"): {"commit": "9" * 40}, ("record:sign_in_review_request", "s2"): {"commit": "7" * 40},      # CR-0132
         ("approval", "a6"): {"kind": "REVIEW", "subject": {"type": "sign_in_review", "id": "s1"}, "approver": human("vera")},
         ("approval", "a7"): {"kind": "REVIEW", "subject": {"type": "sign_in_review", "id": "s2"}, "approver": human("olivia")}}
    return {**r, **changes}


def read(rows):
    store = InMemoryStateStore()
    with store.transaction() as u:
        for (machine, i), data in rows.items():
            if data is not None:
                u.projections.put(projection(machine, i, "ACTIVE", 1, {"project_id": P, **data}), expected_version=0)
    with store.read() as u:
        return makers(ReadView(u), M)


def test_the_authors_and_the_reviewers_of_everything_merged_are_named_and_kept_from_approving():
    """AT-FR-POL-06: every run of a merged task; every person who decided a review of it, also one whose decision was replaced."""
    got = read(records())
    assert got == {"authors": ["run_a", "run_b", "run_c"], "reviewers": ["mark", "rita", "sam", "tess", "vera"]}
    asked = request_payload(SimpleNamespace(command=SimpleNamespace(payload={"approval": got}), effect="approval.request", machine="release",
                                            entity_id="rel_1"), "RELEASE")
    guards = ApprovalGuards(Directory(PEOPLE))

    def may(who, **data):
        return guards.separation_of_duties(SimpleNamespace(
            command=SimpleNamespace(guard_inputs={"approver": who}, actor=human(who)), view=None, machine="approval",
            entity=SimpleNamespace(data={"kind": "RELEASE", "created_by": {"id": "asmh-release-controller", "kind": "service"}, **asked, **data})))[0]
    assert may("olivia") and not any(may(w) for w in ("mark", "rita", "sam", "tess"))


@pytest.mark.parametrize("gone, why", [(("record:merge_request", "mr2"), "int_2"), (("execution_run", "run_c"), "t2")])
def test_a_change_nobody_can_say_the_author_of_asks_for_no_approval(gone, why):
    """AT-FR-POL-06, the negative cases: no merge request on record, none of its runs, and the record of another project."""
    with pytest.raises(PreconditionFailed, match=why):
        read(records(**{}) | {gone: None})
    if gone[0] != "execution_run":
        with pytest.raises(PreconditionFailed, match=why):
            read(records() | {gone: {**records()[gone], "project_id": OTHER}})
