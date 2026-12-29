"""CR-0170 (proposed), the conditions of its second version: the owner attests that a labeller neither wrote nor chose the examples; an expert's yes to a
reproduction is also the GRANTED REVIEW of LLD A10 and gives no other right; and the verification controller decides nothing on a signature while it
cannot establish which keys and roles are in force at that moment. (AT-FR-VR-18, AT-FR-VR-20)

Trusts: the register on the governance branch and the plane's directory as they are now (the branch is a stand-in here, zone_services.Branch). Probes: no statement,
one of a labeller, about other examples or naming the labeller as an author; the signed file without the approval, the approval without the file, another
stored record; no answer of the branch, an empty one, a kept copy whose commit, age or clock does not hold."""
from __future__ import annotations

import json
from datetime import timedelta

import pytest

from asmh.core.api import AsmhError, PolicyDenied, ReadView, Unavailable, ValidationError, record_digest, thaw
from asmh.policy.api import binds_digest
from asmh.verify.service import ExecutorUnavailable
from tests.dev.owner_signing import owner_key
from tests.dev.test_controller_science import bound, desk, lab, paper_served, served, to_the_expert, zone  # noqa: F401 (fixtures)
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_judge_calibration_cases import JUDGE
from tests.dev.test_label_operations import DOC, FAM, TRUTH, box, independence, truth  # noqa: F401 (fixture)
from tests.dev.test_paper_plane import paper  # noqa: F401 (fixture)
from tests.dev.test_phase2_research import plane  # noqa: F401 (fixture)


# ------------------------------------------------------------------------------------------------ the owner's statement on a labeller
def test_at_fr_vr_18_answers_wait_for_the_owners_statement_on_each_labeller(box):  # noqa: F811
    """AT-FR-VR-18: the independence of EACH labeller is documented and attested before the labels are registered."""
    b = box(attested=False)
    def attested(who):
        (b.dir / "op.json").rename(b.dir / "z.json")
        (b.dir / "a.json").write_text(json.dumps(independence(b.prj, who, at=b.cp.clock.dt())))
        lines = b.ops.step(b.prj)
        assert len(lines) == 2 and all("applied" in x for x in lines), lines
    line = b.give("quinn", TRUTH)
    assert "waits" in line and "not attested that quinn neither wrote nor chose" in line and b.needs() == []
    attested("quinn")
    assert [n["answered_by"] for n in b.needs()] == [["quinn"]]
    assert "not attested that olivia" in b.give("olivia", TRUTH) and b.sets() == ()
    attested("olivia")
    assert len(b.sets()) == 2


@pytest.mark.parametrize("target, says", [
    ({"written_by": "quinn"}, "quinn wrote examples"), ({"chosen_by": "Carl C., human:QUINN "}, "quinn chose examples"), ({"written_by": "Quinn  Person"}, "quinn wrote examples"),
    ({"chosen_by": "rita"}, "quinn chose examples"), ({"written_by": " , "}, "names who wrote"), ({"chosen_by": ""}, "none of them empty"), ({"reason": " "}, "none of them empty"),
    ({"examples": "sha256:" + "0" * 64}, "not the example file"), ({"family": "requirement_review"}, "holds examples of claim_check"), ({"independent": "true"}, "names exactly")])
def test_at_fr_vr_18_a_statement_that_documents_no_independence_is_refused(box, target, says):  # noqa: F811
    """AT-FR-VR-18: under any name that the register gives the labeller (rita is a second name of the same person here)."""
    b = box(attested=False)
    (b.dir / "labelling" / "requirement_review.json").write_text(json.dumps(DOC))
    b.persons["rita"] = b.persons["quinn"]
    line = b.attest("quinn", **target)
    assert "refused" in line and says in line, line
    assert "waits" in b.give("quinn", TRUTH)


def test_at_fr_vr_18_only_the_owner_attests(box):  # noqa: F811
    """AT-FR-VR-18: a labeller's key does not, nor an owner's key whose holder owns nothing here; without `person` in the register nobody can tell."""
    b = box(attested=False)
    assert "OWNER_APPROVER key only, not 'LABELLER'" in b.attest("quinn", key=b.keys["quinn"])
    b.owner = owner_key("quinn")
    assert "refused" in (line := b.attest("quinn")) and "owner" in line, line
    b.owner = owner_key("olivia")
    b.ops.trust_of = lambda trust=b.trust: _nameless(trust())
    assert "does not say which person holds the key of quinn" in b.attest("quinn")


def _nameless(trust):
    for e in trust.register.entries:
        e.pop("person")
    return trust


def test_at_fr_vr_18_a_calibration_ends_with_the_owners_statement(served):  # noqa: F811
    """AT-FR-VR-18, FR-VR-31: the statement is verified again whenever the judge is asked for, and before the next calibration."""
    b = served
    b.give("quinn", TRUTH), b.give("olivia", TRUTH)
    b.ops.calibrate(b.prj, FAM, JUDGE, truth)
    R = b.cp.judge_registry(b.prj)
    assert R.calibrated(FAM, JUDGE)
    b.owner[0]["status"] = "REVOKED"
    try:
        ok, why = R.qualification(FAM, JUDGE)
        assert not ok and "no statement of the owner stands any more that" in why
        with pytest.raises(AsmhError, match="no statement of the owner|not attested"):
            b.ops.calibrate(b.prj, FAM, {**JUDGE, "prompt_digest": record_digest({"another": "one"})}, truth)
    finally:
        b.owner[0]["status"] = "ACTIVE"
    assert R.calibrated(FAM, JUDGE)


@pytest.mark.parametrize("make, says", [
    (lambda z: [], "not attested that olivia and quinn"), (lambda z: z.statements()[:1], "not attested that olivia"), (lambda z: None, "names the files"),
    (lambda z: z.statements(examples="sha256:" + "0" * 64), "from other examples"), (lambda z: z.statements(written_by="Olivia"), "olivia wrote examples"),
    (lambda z: z.statements(key=owner_key("quinn", "LABELLER")), "OWNER_APPROVER key only"), (lambda z: z.statements(key=owner_key("mallory")), "not registered"),
    (lambda z: z.files(), "authorization is for")])
def test_at_fr_vr_18_the_service_asks_for_the_owners_statement_itself(desk, make, says):  # noqa: F811
    """AT-FR-VR-18, DEC28-18: whatever the plane says of it; nothing was asked of the judge or signed."""
    with pytest.raises(AsmhError, match=says):
        desk.calibrate(attestations=make(desk))
    assert desk.asked == [] and desk.signed() == 0
    assert len(bound(desk.calibrate()["envelope"])["labels"]["independence"]) == 2


# ------------------------------------------------------------------------------------------------ the approval record of the expert's yes
def approvals(x):
    with x.f.cp.store.read() as u:
        return [p for p in u.projections.list("approval") if p.data["subject"]["type"] == "scientific_replay"]


def signed_file(x):
    with x.f.cp.store.read() as u:
        return next(p for p in u.projections.list("record:owner_operation") if p.data["capability"] == "REPLAY_DECISION")


def test_at_fr_vr_20_the_experts_yes_is_a_granted_review_on_the_stored_replay(paper_served):  # noqa: F811
    """AT-FR-VR-20, LLD A10: bound to the digest of the record as it is stored, and derived from the signature that was verified."""
    x = paper_served()
    to_the_expert(x)
    need, = x.needs()
    x.accept()
    a, = approvals(x)
    op, rec = signed_file(x), x.paper.stage.replays(x.prj).get(x.prj, need["replay"])["record"]
    assert (a.state, a.data["kind"], a.data["required_role"], thaw(a.data["approver"])) == ("GRANTED", "REVIEW", "expert", {"id": "erin", "kind": "human"})
    assert thaw(a.data["binds"])["artifact_digests"] == [record_digest(rec)] and a.data["subject"]["id"] == need["replay"] and rec["expert_review"]
    assert thaw(a.data["decision_binding"]) == {"decision": op.data["authorization"], "item": f"{need['replay']} {need['digest']}", "verdict": "APPROVE", "signer": "erin"}
    assert op.data["result"]["approval"] == a.entity_id and a.data["created_by"]["kind"] == "service" and x.reproduction()["problems"] == []
    with x.f.cp.store.read() as u:
        view = ReadView(u)
        assert x.f.cp.approval_guards.current_digest(view, ("scientific_replay", need["replay"])) == a.data["binds_digest"]
        assert x.ops.decision_problem(view, x.prj, need["replay"], rec) is None
        assert "no approval record in force" in x.ops.decision_problem(view, x.prj, need["replay"], {**rec, "verdict": "PARTIALLY_REPRODUCED"})       # another record
        assert x.ops._replay_approved(view, x.prj, need["replay"], rec, "erin", [op]) and not x.ops._replay_approved(view, "prj_other", need["replay"], rec, "erin", [op])
        assert not x.ops._replay_approved(view, x.prj, need["replay"], rec, "quinn", [op]) and not x.ops._replay_approved(view, x.prj, need["replay"], rec, "erin", [])


def test_at_fr_vr_20_the_signed_file_alone_does_not_replace_the_record(paper_served, monkeypatch):  # noqa: F811
    """AT-FR-VR-20: nor the record alone the file; a record that was taken back ends the reproduction, and the same yes does not bring it back."""
    x = paper_served()
    to_the_expert(x)
    real = type(x.ops)._approve_replay
    monkeypatch.setattr(type(x.ops), "_approve_replay", lambda self, _p, d, _w, said, _g: {"replay": said["replay_id"], "verdict": d["record"]["verdict"]})
    x.accept()
    assert x.one()["verdict"] == "REPRODUCED" and approvals(x) == [] and "no approval record in force" in x.reproduction()["problems"][0]
    monkeypatch.setattr(type(x.ops), "_approve_replay", real)
    op, rid = signed_file(x), signed_file(x).data["target"]["replay"]
    d, who = x.paper.stage.replays(x.prj).get(x.prj, rid), {"id": "erin", "kind": "human"}
    from asmh.verify.api import decision_of
    again = lambda: x.ops._approve_replay(x.prj, d, who, decision_of(thaw(op.data["target"])), {"authorization": op.data["authorization"]})  # noqa: E731
    out = again()
    assert x.reproduction()["problems"] == [] and again() == out and len(approvals(x)) == 1
    with monkeypatch.context() as m:
        m.setattr(x.f.cp.clock, "dt", lambda now=x.f.cp.clock.dt: now() + timedelta(days=366))
        assert "no approval record in force" in x.reproduction()["problems"][0]                                                 # it ran out
    x.f.cp.approvals.revoke(out["approval"], who)
    assert "no approval record in force" in x.reproduction()["problems"][0]
    with pytest.raises(PolicyDenied, match="is REVOKED: a new version"):
        again()


@pytest.mark.parametrize("cut", ["request", "grant"])
def test_at_fr_vr_20_a_crash_before_the_approval_owes_it(paper_served, monkeypatch, cut):  # noqa: F811
    """AT-FR-VR-20: the decision is on record, the approval is not: the reproduction does not count yet, and the same file completes it once."""
    x = paper_served()
    to_the_expert(x)
    A, real = type(x.f.cp.approvals), getattr(type(x.f.cp.approvals), cut)

    def dies(self, *a, **kw):
        raise Unavailable("the plane was killed")
    monkeypatch.setattr(A, cut, dies)
    assert "applied" not in x.give() and x.one()["verdict"] == "REPRODUCED" and x.reproduction() is None
    monkeypatch.setattr(A, cut, real)
    assert "applied" in x.ops.step(x.prj)[0] and [a.state for a in approvals(x)] == ["GRANTED"] and x.z.signed() == 1 and x.reproduction()["problems"] == []


def test_at_fr_vr_20_a_no_is_no_approval(paper_served):  # noqa: F811
    """AT-FR-VR-20: a rejection grants nothing and counts without a record."""
    x = paper_served()
    to_the_expert(x)
    assert "applied" in x.give(decision="REJECT")
    assert approvals(x) == [] and "NOT_REPRODUCED" in x.reproduction()["problems"][0]


def test_at_fr_vr_20_the_expert_gets_no_general_approval_authority(paper_served):  # noqa: F811
    """AT-FR-VR-20, FR-POL-05: the role decides one kind of approval about one kind of subject, with a signature; an owner or reviewer does not decide it."""
    x = paper_served()
    to_the_expert(x)
    cp, erin, digest = x.f.cp, {"id": "erin", "kind": "human"}, "sha256:" + "a" * 64
    ask = lambda kind="REVIEW", subject=("project", x.prj), role=None: cp.approvals.request(  # noqa: E731
        project_id=x.prj, kind=kind, scope={"action": f"approve.{kind}", "target": "/".join(subject)}, binds={"artifact_digests": [digest]}, subject=subject,
        requested_by={"id": "asmh-control-plane", "kind": "service"}, required_role=role)
    grant = lambda rid, who, **kw: cp.approvals.grant(rid, who, cp.approvals.record(rid)["binds_digest"], **kw)  # noqa: E731

    def refused(says, do):
        with pytest.raises(AsmhError) as e:
            do()
        text = " ".join(map(str, e.value.extensions.get("failed", ()))) + " " + e.value.detail
        assert says in text, text
    from asmh.policy.api import APPROVER_ROLES
    for kind in sorted(set(APPROVER_ROLES) - {"RELEASE", "STAGING_DEPLOY"}):
        assert "expert" not in APPROVER_ROLES[kind]
        with pytest.raises(ValidationError, match="decided by"):
            ask(kind, role="expert")
        refused("cannot decide", lambda: grant(ask(kind), erin))
        if kind != "REVIEW":
            with pytest.raises(ValidationError, match="by a REVIEW alone"):
                ask(kind, ("scientific_replay", "art_x"))
    rid = ask(subject=("scientific_replay", "art_x"))
    signed = lambda who: {"decision": digest, "item": "x", "verdict": "APPROVE", "signer": who}  # noqa: E731
    refused("own signed decision on it alone", lambda: grant(rid, erin))                       # the ordinary way of an approval
    refused("own signed decision on it alone", lambda: cp.approvals.deny(rid, erin))
    for who in ("olivia", "quinn"):
        refused("cannot decide REVIEW", lambda: grant(rid, {"id": who, "kind": "human"}, decision=signed(who)))
    refused("subject unknown", lambda: grant(rid, erin, decision=signed("erin")))              # and never for a replay that is not there
    assert approvals(x)[0].state == "REQUESTED" and binds_digest({"artifact_digests": [digest]}) == approvals(x)[0].data["binds_digest"]


# ------------------------------------------------------------------------------------------------ whether keys and roles are current
def _down(z):
    z.branch.up = False


def _no_way(z):
    from tests.dev import zone_services as Z
    Z.installed(z.path, register_socket=None)


OUT = [(_down, "the branch cannot be reached"), (lambda z: z.branch.close(), "Refused"), (_no_way, "names no way"), (lambda z: setattr(z.branch, "entries", []), "names nobody"),
       (lambda z: setattr(z.branch, "commit", lambda text: "latest"), "names no commit")]


@pytest.mark.parametrize("ends, says", OUT)
def test_at_fr_vr_18_the_service_measures_no_judge_when_it_cannot_establish_what_is_in_force(desk, ends, says):  # noqa: F811
    """AT-FR-VR-18, CR-0170 point 6: no labeller's or owner's signature counts then, although the service read the same register a moment ago."""
    assert desk.calibrate()["report"]["status"] == "CALIBRATED"
    asked, signed = len(desk.asked), desk.signed()
    ends(desk)
    with pytest.raises(ExecutorUnavailable, match=f"cannot establish which keys and roles.*{says}"):
        desk.calibrate()
    assert (len(desk.asked), desk.signed()) == (asked, signed)


@pytest.mark.parametrize("ends, says", OUT)
def test_at_fr_vr_20_the_service_takes_no_decision_when_it_cannot_establish_what_is_in_force(lab, ends, says):  # noqa: F811
    """AT-FR-VR-20: the same for an expert; the replay stays open."""
    x = lab()
    env = x.decision(x.replay())
    ends(x.z)
    with pytest.raises(Unavailable, match=f"cannot establish which keys and roles.*{says}"):
        x.decide(env)
    assert x.z.signed() == 0 and x.replay()["data"]["status"] == "AWAITING_EXPERT"


def test_at_fr_vr_18_a_copy_of_the_register_ends_with_the_next_commit_and_after_a_day(desk):  # noqa: F811
    """AT-FR-VR-18: the copy is kept while the head of the branch is the same, asked for each time, and for 24 hours at most; a role that is taken away or a key that
    is revoked ends it at once, and so does the owner's revocation on this computer."""
    now, b = [desk.controller.clock()], desk.branch
    desk.controller.clock = lambda: now[0]
    names = lambda: {(e["identity"], e["role"]) for e in desk.controller.reviewers_now() if e["status"] == "ACTIVE"}  # noqa: E731
    all_, head = names(), b.commit(json.dumps({"entries": b.entries}))
    assert len(all_) == 5 and names() == all_ and b.known == ["", head]                       # the copy was kept, and the branch was asked all the same
    now[0] += 24 * 3600 - 1
    assert names() == all_ and b.known[-1] == head
    now[0] += 2
    assert names() == all_ and b.known[-1] == ""                                              # read anew, though it is the same
    now[0] -= 60
    assert names() == all_ and b.known[-1] == ""                                              # a clock that went back: nobody knows how old the copy is
    entries = b.entries
    desk.people(e for e in entries if (e["identity"], e["role"]) != ("olivia", "LABELLER"))
    assert names() == all_ - {("olivia", "LABELLER")}
    desk.people({**e, "status": "REVOKED"} if e["identity"] == "quinn" else e for e in entries)
    assert names() == all_ - {("quinn", "LABELLER")}
    desk.people(entries)
    from tests.dev import zone_services as Z
    erin = next(e["key_id"] for e in entries if e["identity"] == "erin")
    Z.installed(desk.path, revocations={"keys": {erin: {}}})
    assert names() == all_ - {("erin", "EXPERT")}
    b.up = False
    with pytest.raises(Unavailable, match="cannot establish"):
        names()
    b.up = True
    assert names() == all_ - {("erin", "EXPERT")} and b.known[-1] == ""                       # nothing was left of the copy that nobody confirmed


def test_at_fr_vr_18_a_key_revoked_while_the_judge_is_measured_ends_the_measurement(desk):  # noqa: F811
    """AT-FR-VR-18: the register is read once more before the report is signed."""
    entries = desk.branch.entries

    def judge(c):
        desk.people({**e, "status": "REVOKED"} if e["identity"] == "quinn" else e for e in entries)
        return truth(c)
    with pytest.raises(PolicyDenied, match="is revoked"):
        desk.calibrate(judge)
    assert desk.asked and desk.signed() == 0
    desk.people(entries)
    assert desk.calibrate()["report"]["status"] == "CALIBRATED"


def test_at_fr_vr_20_the_signed_decision_waits_and_ends_with_the_key(paper_served):  # noqa: F811
    """AT-FR-VR-20: on the plane an outage is no refusal: the same file is taken once the branch can be read. Later the reproduction rests on it only while the branch
    says so, whatever the plane's own copy of the register says."""
    x = paper_served()
    to_the_expert(x)
    x.z.branch.up = False
    assert "waits" in (line := x.give()) and "cannot establish which keys and roles" in line, line
    assert approvals(x) == [] and x.reproduction() is None
    x.z.branch.up = True
    assert "applied" in x.ops.step(x.prj)[0] and x.reproduction()["problems"] == []
    entries = x.z.branch.entries
    x.z.people({**e, "status": "REVOKED"} if e["identity"] == "erin" else e for e in entries)
    assert "no signed decision" in x.reproduction()["problems"][0]
    x.z.people({**e, "role": "LABELLER"} if e["identity"] == "erin" else e for e in entries)
    assert "no signed decision" in x.reproduction()["problems"][0]
    x.z.people(entries)
    assert x.reproduction()["problems"] == []
    x.z.branch.up = False
    assert x.reproduction()["problems"], "nobody can say whether the key is still good"
