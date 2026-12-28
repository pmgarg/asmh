"""S4.3.1 and S5.2.4: signed labels and signed decisions count as long as their signer does. A key that was revoked, or a role that was taken away, ends
what rests on it: the calibration of a judge, the reproduction of a paper. And whoever reviewed a product does not decide on its replay.
(AT-FR-VR-18, AT-FR-VR-20)"""
from __future__ import annotations

import pytest

from asmh.core.api import PolicyDenied, ValidationError, record_digest
from asmh.verify import calibration as C
from tests.dev.owner_signing import owner_register
from tests.dev.test_controller_science import lab, paper_served, served, to_the_expert, zone  # noqa: F401 (fixtures)
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_judge_calibration_cases import JUDGE
from tests.dev.test_label_operations import EXAMPLES, FAM, TRUTH, box, truth  # noqa: F401 (fixture)
from tests.dev.test_paper_plane import paper  # noqa: F401 (fixture)
from tests.dev.test_phase2_research import plane  # noqa: F401 (fixture)


# ------------------------------------------------------------------------------------------------ a revoked key
@pytest.mark.parametrize("with_service", [True, False], ids=["service", "plane"])
def test_at_fr_vr_18_a_judge_stops_counting_with_the_key_of_a_labeller(served, with_service):
    """AT-FR-VR-18: registered labels, a finished calibration and the next one rest on both people's keys as the register is now."""
    b = served
    if not with_service:
        b.cp.verification_service, b.cp.evidence_producers[b.prj] = None, b.ev.producer
        b.cp.evidence_store_of = b.ev.store
    b.give("quinn", TRUTH), b.give("olivia", TRUTH)
    status = lambda v: b.keys["olivia"][0].update(status=v)  # noqa: E731
    try:
        status("REVOKED")
        with pytest.raises((PolicyDenied, ValidationError), match="two people|do not count any more"):
            b.ops.calibrate(b.prj, FAM, JUDGE, truth)
        status("ACTIVE")
        assert b.cp.judge_registry(b.prj).calibrated(FAM, JUDGE) is False
        fresh = {**JUDGE, "prompt_digest": record_digest({"another": "prompt"})}
        b.ops.calibrate(b.prj, FAM, fresh, truth)
        R = b.cp.judge_registry(b.prj)
        assert R.qualification(FAM, fresh) == (True, "")
        status("REVOKED")
        ok, why = R.qualification(FAM, fresh)
        assert not ok and "the signed answers of olivia do not count any more" in why
    finally:
        status("ACTIVE")
    assert R.calibrated(FAM, fresh)
    b.cp.directory.principals["quinn"]["roles"] = []                           # a role that was taken away is no different
    assert not b.cp.judge_registry(b.prj).calibrated(FAM, fresh)


def test_at_fr_vr_18_labels_without_signed_answers_measure_no_judge(box):  # noqa: F811
    """AT-FR-VR-18: item sets that somebody wrote into the plane's register carry two names and no signature."""
    b = box()
    R = b.cp.judge_registry(b.prj)
    sets = C.register_labels(R, EXAMPLES, [({"id": who, "kind": "human"}, TRUTH) for who in ("quinn", "olivia")])
    b.cp.evidence_producers[b.prj] = b.ev.producer
    with pytest.raises((PolicyDenied, ValidationError), match="no signed answers stand behind them"):
        C.run_calibration(b.cp.judge_registry(b.prj), family=FAM, judge=JUDGE, item_sets=sets, content_of=lambda d: EXAMPLES[d]["content"], ask=truth)


def test_at_fr_vr_20_a_replay_stops_counting_with_the_experts_key(paper_served):
    """AT-FR-VR-20, AT-FR-RS-03: the research does not rest on a decision whose key was revoked, or whose expert is none any more."""
    x = paper_served()
    to_the_expert(x)
    assert "applied" in x.give() and x.reproduction()["problems"] == []
    entry = x.keys["erin"][0]
    entry["status"] = "REVOKED"
    try:
        assert "no signed decision of an expert stands behind it any more" in x.reproduction()["problems"][0]
    finally:
        entry["status"] = "ACTIVE"
    assert x.reproduction()["problems"] == []
    roles = x.f.cp.directory.principals["erin"]["roles"]
    x.f.cp.directory.principals["erin"]["roles"] = ["qa"]
    assert "no signed decision" in x.reproduction()["problems"][0]
    x.f.cp.directory.principals["erin"]["roles"] = roles
    x.f.cp.owner_operations = None
    assert "no channel" in x.reproduction()["problems"][0]


def test_at_fr_vr_20_the_service_counts_no_revoked_expert(lab):  # noqa: F811
    """AT-FR-VR-20: the verification service reads its own copy of the register: a key revoked there decides nothing, with a file from before too."""
    x = lab()
    got = x.replay()
    good, entries = x.decision(got), list(x.z.controller.reviewers)
    x.z.people({**e, "status": "REVOKED"} if e["identity"] == "erin" else e for e in entries)
    with pytest.raises(PolicyDenied, match="is revoked"):
        x.decide(good)
    assert x.z.signed() == 0
    x.z.people(entries)
    assert x.decide(good)["data"]["record"]["verdict"] == "REPRODUCED"


# ------------------------------------------------------------------------------------------------ who reviewed, and who decides
def test_at_fr_vr_20_whoever_reviewed_the_code_does_not_decide_on_its_replay(paper_served):
    """AT-FR-VR-20: neither under the same name nor under another one, and not while the register leaves open who somebody is. Another expert can."""
    x = paper_served()
    to_the_expert(x)
    assert x.paper.reviewers(x.prj, x.needs() and x.one()["contract_id"]) == ["quinn"]
    x.f.cp.directory.principals["quinn"]["roles"] = ["qa", "expert"]
    assert "refused" in (line := x.give("quinn")) and "whoever reviewed the code" in line, line
    for persons, why in (({"erin": "Quinn Q.", "quinn": "Quinn Q."}, "same person"), ({"erin": "", "quinn": "Quinn Q."}, "do not say which person|person")):
        kept, x.persons = x.persons, persons
        if not persons["erin"]:
            x.ops.trust_of = lambda: owner_register(x.keys["erin"][0], {**x.keys["quinn"][0], "person": "Quinn Q."})
        line = x.give()
        assert "refused" in line and any(w in line for w in why.split("|")), line
        x.persons = kept
    assert x.one()["state"] == "AWAITING_EXPERT" and x.z.signed() == 0
    x.ops.trust_of = lambda: owner_register(*({**k[0], "person": x.persons[w]} for w, k in x.keys.items()))
    x.accept()
    assert x.reproduction()["problems"] == []


def test_at_fr_vr_20_every_reviewer_of_every_round_is_named(monkeypatch):
    """AT-FR-VR-20: who accepted a round, who corrected one, and who refused a review; the controller's own entries are nobody."""
    from asmh.research.paper.repair import PaperBuilds

    def by(who, kind="human"):
        return {"by": {"id": who, "kind": kind}}
    rounds = [{"verdicts": {"u1": by("ann"), "u2": by("controller", "service")}, "refused_reviews": [by("bob")]}, {"verdicts": {"u1": by("cid"), "u2": {}}}]
    builds = object.__new__(PaperBuilds)
    monkeypatch.setattr(builds, "_open", lambda _project, _contract: (None, None, {"rounds": rounds}), raising=False)
    assert builds.reviewers("prj", "contract") == ["ann", "bob", "cid"]
