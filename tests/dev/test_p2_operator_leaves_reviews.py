"""An approval the evaluation operator may not decide reaches a person (CR-0012 item 3, FR-RS-11): the running phase 2 plane, the
real evaluation operator, the conductor's own turn and the trial's signed review port.

What it trusts: the operator's rule (packaged, named by digest in the owner-approved protocol) for the record types it may review;
the committed records of the approval's project; the reviewer register for who may sign. Probed: contested research evidence, a lower
research depth, a record of another project, a subject that does not exist, and a decision the approval guards refuse."""
from __future__ import annotations

import functools
import json
import sys
from types import SimpleNamespace

import pytest

from asmh.core.api import new_id, thaw
from asmh.evals.approval_review import RunnerApprovalReviewer
from asmh.evals.conductor import Conductor, HumanDecision
from asmh.evals.operator import DECISION_RECORD, OPERATOR, EvaluationOperator, RuleCheck
from asmh.evals.protocol import protocol_digest
from asmh.evals.reviewers import ReviewerRegister, ReviewerTrust, load_credential
from asmh.sched.phase2_research import depth_request_id
from tests.dev import phase2_research_world as W
from tests.dev import test_integration_flow as IF
from tests.dev import test_p2_real_trial_people as TP
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_phase2_research import level2, plane, records  # noqa: F401


@pytest.fixture
def trial(plane, tmp_path, monkeypatch):  # noqa: F811
    """An evaluation project under the approved protocol, whose conductor asks the operator and then the signed review port."""
    def make(research=None):
        proto, review = IF._eval_protocol()
        rc = RuleCheck(proto, review)
        entry, cred = TP.RR._owner(tmp_path / "keys")
        people = {**W.DIRECTORY.principals, "asmh-eval-operator": {"kind": "evaluation_operator", "roles": []},
                  TP.RR.OWNER_ID: {"kind": "human", "roles": ["owner", "reviewer"]}}
        monkeypatch.setattr(W, "DIRECTORY", type(W.DIRECTORY)(people))
        monkeypatch.setattr(IF, "to_requirements", functools.partial(IF.to_requirements, evaluation={
            "protocol_digest": protocol_digest(proto), "trial_id": "t1", "arm": "F"}))
        f = plane(research, operator_rule_current=rc)
        op = EvaluationOperator(f.p.store, rc, record=f.p.eng.put_record)
        root = tmp_path / "reviews"
        port = RunnerApprovalReviewer(f.p, op, root, ReviewerTrust(ReviewerRegister([entry])), log=lambda s: None)

        def conductor(human=port):
            return Conductor(f.cp, f.prj, human=human, wait=lambda s: None)
        return SimpleNamespace(f=f, op=op, port=port, root=root, cred=load_credential(cred), conductor=conductor)
    return make


def reviews(f, subject=None):
    return [a for a in f.p.listing("approval") if a.data.get("kind") == "REVIEW" and a.state == "REQUESTED"
            and subject in (None, (a.data.get("subject") or {}).get("id"))]


def denials(f):
    return [r.entity_id for r in records(f, DECISION_RECORD) if r.data.get("outcome") == "DENY"]


def signed(x, rid):
    packet = json.loads((x.root / rid / "packet.json").read_text())
    (x.root / rid / "decision.json").write_text(json.dumps(TP._signed(packet, x.cred)))
    return packet


def test_contested_research_is_put_to_the_person_and_the_dependant_goes_on(trial):
    x = trial(W.contested_settings())
    f = x.f
    res, build = f.brownfield()
    c = x.conductor()
    f.step()
    f.contested_research(res)
    (ev,) = records(f, "research_evidence")
    assert ev.data["outcome"] == "EXPERT_REVIEW_REQUIRED" and f.state(build) == "BLOCKED"
    (ask,) = reviews(f, ev.entity_id)
    assert c._answer_approvals() == [f"left open {ask.entity_id}"]
    assert denials(f) == [] and [r.data["outcome"] for r in records(f, DECISION_RECORD) if r.entity_id == ask.entity_id] in ([], ["LEFT_OPEN"])
    assert ask.entity_id in {p["approval"] for p in c.pending_human()}                    # the trial pauses for a person
    packet = signed(x, ask.entity_id)
    assert packet["content"][f"record:research_evidence/{ev.entity_id}"]
    (shown,) = packet["content"][f"research/{res}"]["claims"]                             # what they decide about, not only its ids
    assert shown["status"] == "CONTESTED" and shown["statement"] and packet["effect"].startswith("APPROVE lets the work")
    assert [p["quote"] for p in shown["contradicting"]] == [W.LAB_NO] and shown["supporting"][0]["url"] == W.PG_DOC
    c._answer_approvals()
    assert thaw(f.p.proj("approval", ask.entity_id).data)["approver"]["id"] == TP.RR.OWNER_ID and f.p.state("approval", ask.entity_id) == "GRANTED"
    f.step()
    assert f.state(build) == "LEASED"


def test_the_persons_words_reach_the_work_that_answers_their_no(trial, monkeypatch):
    """CORE2-06: a signed no without its reason has the author guess, at the price of another round."""
    sys.path.insert(0, str(TP.ROOT / "tools"))
    import reviewer_cli as CLI
    x = trial(W.contested_settings())
    f = x.f
    res, _build = f.brownfield()
    c = x.conductor()
    f.step()
    f.contested_research(res)
    (ev,) = records(f, "research_evidence")
    (ask,) = reviews(f, ev.entity_id)
    c._answer_approvals()
    at, typed = x.root / ask.entity_id, iter(["deny", "the lab measured another version"])
    monkeypatch.setattr(sys, "stdin", SimpleNamespace(isatty=lambda: True))
    monkeypatch.setattr("builtins.input", lambda *_a: next(typed))
    got = CLI.approval_review(x.cred, json.loads((at / "packet.json").read_text()), verdict=None, acknowledged=[], notes="",
                              confirm=lambda s: s.rsplit("Type exactly: ", 1)[1].strip())
    (at / "decision.json").write_text(json.dumps(got))
    c._answer_approvals()
    no = f.p.proj("approval", ask.entity_id)
    assert (no.state, no.data["decision_notes"]) == ("DENIED", "the lab measured another version")


def test_a_lower_research_depth_is_put_to_the_person(trial):
    x = trial()
    f = x.f
    res = f.new_product()
    c = x.conductor()
    f.step()
    assert f.research.set_depth(res, 1, {"id": TP.RR.OWNER_ID, "kind": "human"})["status"] == "REVIEW_REQUESTED"
    (ask,) = reviews(f, depth_request_id(res, 1))
    for _ in range(2):
        assert c._answer_approvals() == [f"left open {ask.entity_id}"]
    assert denials(f) == []
    packet = json.loads((x.root / ask.entity_id / "packet.json").read_text())
    (asked,) = packet["content"].values()
    assert (asked["requested_level"], asked["current_level"], asked["task_id"]) == (1, 2, res)
    assert f"task {res} from 2 to 1, and to no other level" in packet["effect"]


def test_the_operator_still_decides_a_research_plan_and_nothing_of_another_project_or_unknown(trial):
    x = trial()
    f = x.f
    res, _ = level2(f)
    f.step()
    (ask,) = reviews(f)
    base = {**thaw(ask.data), "id": ask.entity_id, "state": ask.state}
    other = {**thaw(f.p.proj("record:research_plan", base["subject"]["id"]).data), "project_id": new_id("prj")}
    f.p.eng.put_record("research_plan", foreign := new_id("art"), {k: v for k, v in other.items() if k != "project_id"},
                       project_id=other["project_id"], actor=IF.SVC, idempotency_key="foreign")
    for sid in (foreign, new_id("art"), res):
        assert x.op.decide({**base, "id": new_id("apr"), "subject": {"type": "artifact", "id": sid}}) is None
        assert "a person's" in x.op.log[-1].reason
    assert x.op.decide({**base, "id": new_id("apr"), "subject": {"type": "research_evidence", "id": base["subject"]["id"]}}) is None
    out = x.conductor()._answer_approvals()
    assert out == [f"granted {ask.entity_id} by {OPERATOR['id']}"] and denials(f) == []


def test_a_refused_decision_of_the_operator_goes_to_the_person_and_blocks_no_other_ask(trial):
    """Whatever the operator answers, the guards have the last word: a refused answer leaves the approval to the person, and the
    approvals after it are still answered in the same turn."""
    x = trial()
    f = x.f
    res = f.new_product()
    f.step()
    f.research.set_depth(res, 1, dict(IF.OWNER))                 # another person than the one who signs the decision below
    (depth,) = reviews(f)
    run, tok = f.start(res)
    assert f.propose(res, run, tok, "research_plan.update", {"plan": f.by_run(run, f.bodies().std_plan())})["status"] == "ACCEPTED"
    assert f.finish(res, run, tok) == "SUCCEEDED"
    f.step()
    (plan,) = [a for a in reviews(f) if a.entity_id != depth.entity_id]
    real, seen = x.op.decide, []

    def wrong(a):
        seen.append(a["id"])
        return HumanDecision(False, dict(OPERATOR), "a wrong answer") if a["id"] == depth.entity_id else real(a)
    x.op.decide = wrong
    c = x.conductor()
    c.open_approvals = lambda real=c.open_approvals: sorted(real(), key=lambda a: a["id"] != depth.entity_id)
    out = c._answer_approvals()
    assert out[0].startswith(f"left open {depth.entity_id}: the decision by {OPERATOR['id']} was refused") and "reviews only" in out[0]
    assert out[1] == f"granted {plan.entity_id} by {OPERATOR['id']}"
    assert c._answer_approvals() == [f"left open {depth.entity_id}"] and seen.count(depth.entity_id) == 1
    signed(x, depth.entity_id)
    c._answer_approvals()
    assert f.p.state("approval", depth.entity_id) == "GRANTED"

