"""The owner's signing round carries an agent's blocking question (RUN-05): collect on the runner, one number typed on the owner's machine,
deliver, and the run applies the answer."""
from __future__ import annotations

import json
import os
import re
import stat
import sys
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from asmh.core.api import sign_data_statement, thaw
from asmh.evals import approval_review as AR
from asmh.evals.api import DataAdmissionChannel
from asmh.evals.conductor import Conductor, completion_facts
from asmh.evals.reviewers import ReviewerRegister, ReviewerTrust
from asmh.sched.api import OwnerOperations
from tests.dev.k5_fixtures import typed_phrase
from tests.dev.owner_signing import owner_key, owner_register
from tests.dev.test_cp27_phase1_data_admission import _world
from tests.dev.test_cp33_h2_budget_raise import World
from tests.dev.test_ir2_run05_owner_answers import KEY, Asked
from tests.dev.test_p2_real_trial_people import ROOT
from tests.dev.test_req_proposals import OWNER, p, store  # noqa: F401 (fixtures)

sys.path.insert(0, str(ROOT / "tools"))
import owner_round as O  # noqa: E402


@pytest.fixture
def waiting(p, tmp_path):  # noqa: F811
    return _asked(p, tmp_path)


def _asked(p, tmp_path, **over):  # noqa: F811
    asked = Asked(p, tmp_path, **over)
    asked.ops = OwnerOperations(p.cp, tmp_path / "state/owner-operations", trust_of=lambda: owner_register(KEY[0], owner_key()[0]),
                                clock=lambda: datetime.now(timezone.utc))
    assert asked.ops.step(p.prj) == []
    return asked


def _round(tmp_path, monkeypatch, *typed):
    state, bundle, answers = tmp_path / "state", tmp_path / "bundle.json", tmp_path / "answers.json"
    got = O.collect(state, tmp_path / "reviews", "r", bundle, settle_s=0)
    monkeypatch.setattr(O.CLI, "load_credential", lambda _path: KEY[1])
    said, left = [], [got["code"], *typed]

    def ask(text):
        said.append(text)
        return left.pop(0)
    signed = O.sign(bundle, "unused", answers, ask=ask, confirm=lambda s: (said.append(s), re.search(r"Type exactly: (.+)\n", s)[1].strip())[1])
    return got, said, signed, O.deliver(bundle, answers, state, tmp_path / "reviews", "r", tmp_path / "register.json")


def test_the_owner_answers_with_a_number_and_the_task_goes_on(waiting, tmp_path, monkeypatch):
    p = waiting.p  # noqa: F811
    got, said, signed, out = _round(tmp_path, monkeypatch, "", "3", "USD", "2")
    assert out["delivered"] == signed["signed"] == got["items"] and not out["not_delivered"], (signed, out)
    shown = "\n".join(said)
    assert "EUR or USD?" in shown and "1. EUR" in shown and "type a number from 1 to 2" in shown and "choice" in shown
    assert O.pending(tmp_path / "state", tmp_path / "reviews") == {}              # delivered, not read yet: not asked twice
    (line,) = waiting.ops.step(p.prj)
    assert ": applied (" in line, line
    ((_, rec),) = waiting.records().items()
    assert (rec["status"], rec["answer"]) == ("ANSWERED", "USD")
    assert O.pending(tmp_path / "state", tmp_path / "reviews") == {}
    p.cp.triggers.advance(p.prj)
    assert p.state("task", waiting.task) != "SUSPENDED"


def test_a_refused_answer_is_asked_again_with_the_reason(waiting, tmp_path, monkeypatch):
    _round(tmp_path, monkeypatch, "1")
    f = next((tmp_path / "state/owner-operations").glob("prj_*/answer-*.json"))
    f.write_text(json.dumps({**json.loads(f.read_text()), "signatures": []}))
    (line,) = waiting.ops.step(waiting.p.prj)
    assert ": refused: " in line, line
    got = O.collect(tmp_path / "state", tmp_path / "reviews", "r", tmp_path / "again.json", settle_s=0)
    (item,) = json.loads((tmp_path / "again.json").read_text())["items"]
    assert len(got["items"]) == 1 and "refused" in item["refused_before"]


class _Port:
    """The attended run's human port beside the owner operations, one turn at a time as the conductor gives it."""

    def __init__(self, waiting, tmp_path):
        self.p = waiting.p
        self.port = AR.RunnerApprovalReviewer(self.p, SimpleNamespace(decide=lambda a: None), tmp_path / "reviews/approvals",
                                              owner_register(KEY[0], owner_key()[0]), log=lambda s: None)

    def turn(self):
        self.port.settle(self.p.prj)
        for a in self.p.listing("approval"):
            if a.state == "REQUESTED":
                self.port.decide({**thaw(a.data), "id": a.entity_id, "state": a.state})


def _offered(tmp_path):
    return sorted(v["kind"] for v in O.pending(tmp_path / "state", tmp_path / "reviews").values())


def test_one_question_is_one_item_of_the_round(waiting, tmp_path, monkeypatch):
    """V-SEE-03: its ASK and the escalation of its suspended task were offered too: a no to the first ended the question for good, a yes
    to the second resumed nothing."""
    p, port = waiting.p, _Port(waiting, tmp_path)  # noqa: F811
    port.turn()
    assert {(a.data["kind"], a.state) for a in p.listing("approval")} >= {("ASK", "REQUESTED"), ("ESCALATION", "REQUESTED")}
    assert _offered(tmp_path) == ["owner-question"]
    c = Conductor.__new__(Conductor)
    c.cp, c.project_id, c.human_dependencies = p.cp, p.prj, {}
    assert [n["kind"] for n in c.pending_human()] == ["OWNER_QUESTION"]
    _round(tmp_path, monkeypatch, "2")
    waiting.ops.step(p.prj)
    p.cp.triggers.advance(p.prj)
    port.turn()
    assert p.state("task", waiting.task) != "SUSPENDED" and _offered(tmp_path) == []
    assert c.pending_human() == []
    (left,) = [a for a in p.listing("approval") if a.state == "REQUESTED"]          # K2 has no transition that ends it
    assert left.data["kind"] == "ESCALATION" and left.entity_id not in completion_facts(p.cp, p.prj)["no_open_approvals"]


def test_a_question_that_holds_nothing_up_is_answered_with_one_of_its_options_too(p, tmp_path, monkeypatch):  # noqa: F811
    a = _asked(p, tmp_path, blocking=False)
    port = _Port(a, tmp_path)
    port.turn()
    (item,) = O.pending(tmp_path / "state", tmp_path / "reviews").values()
    assert (item["kind"], item["question"]["blocking"]) == ("owner-question", False)
    _round(tmp_path, monkeypatch, "1")
    assert ": applied (" in a.ops.step(p.prj)[0]
    port.turn()
    ((_, rec),) = a.records().items()
    assert _offered(tmp_path) == [] and rec["answer"] == "EUR" and p.state("task", a.task) == "RUNNING"


def test_a_question_the_owner_denied_is_not_offered_again_and_says_what_is_left(waiting, tmp_path):
    p, port = waiting.p, _Port(waiting, tmp_path)  # noqa: F811
    ((_, rec),) = waiting.records().items()
    p.cp.approvals.deny(rec["approval"], OWNER)
    waiting.ops.step(p.prj)
    port.turn()
    assert _offered(tmp_path) == [] and p.state("task", waiting.task) == "SUSPENDED"
    (row,) = p.req.denied_questions(p.prj)
    assert row["kind"] in AR.SCOPE_CHANGES and "cancel the task" in port.port.unanswerable(row)


def test_a_packet_whose_approval_was_decided_elsewhere_is_not_offered_any_more(waiting, tmp_path):
    p, port = waiting.p, _Port(waiting, tmp_path)  # noqa: F811
    aid = p.cp.approvals.request(
        project_id=p.prj, kind="ASK", scope={"action": "approve.ASK", "target": f"project/{p.prj}"}, binds={"artifact_digests": ["sha256:" + "a" * 64]},
        subject=("project", p.prj), requested_by={"id": "asmh-test", "kind": "service"})
    port.turn()
    assert _offered(tmp_path) == ["approval-review", "owner-question"]
    p.cp.approvals.deny(aid, OWNER)
    port.turn()
    assert _offered(tmp_path) == ["owner-question"]


# ------------------------------------------------------------------------------------------- the data admission (owner decision 21)
def test_the_owner_admits_the_projects_data_in_the_first_round(tmp_path, monkeypatch, identity_keys):
    q, *_ = _world(tmp_path / "w", identity_keys, "absent")
    q.cp.reviewer_trust = ReviewerTrust(ReviewerRegister([KEY[0]]))
    d, rounds = tmp_path / "state" / "data-admission" / q.prj, []

    def owner(_seconds):
        """The generation waits: first a file of a foreign key arrives, then the owner answers what is asked again."""
        if not rounds:
            packet = json.loads((d / "packet.json").read_text())
            (d / "admission.json").write_text(json.dumps(sign_data_statement(packet, owner_key("someone-else")[1], typed_phrase)))
            assert O.pending(tmp_path / "state", tmp_path / "reviews") == {}          # delivered, not read yet: not asked twice
            rounds.append(None)
        elif rounds == [None] and not (d / "admission.json").exists():
            rounds.append(_round(tmp_path, monkeypatch))
        if (d / "admission.json").exists():
            os.utime(d / "admission.json", (1, 1))
    DataAdmissionChannel(d.parent, provenance="SYNTHETIC_FIXTURE", dataset={"description": "the request", "source": "tests/dev"}, wait_s=60,
                         poll_s=5, clock=lambda n=iter(range(99)): next(n), sleep=owner, log=lambda m: None).admit(q.cp, q.prj)
    got, said, signed, out = rounds[1]
    assert got["items"] == signed["signed"] == out["delivered"] == [f"{O.ADMISSION}/{q.prj}"], (got, signed, out)
    assert "SYNTHETIC_FIXTURE" in "\n".join(said) and q.cp.data_admission_problems(q.prj) == []
    (item,) = json.loads((tmp_path / "bundle.json").read_text())["items"]
    assert "refused" in item["refused_before"]                                          # why the first file did not count
    assert O.pending(tmp_path / "state", tmp_path / "reviews") == {}


# ------------------------------------------------------------------------------------- a charge whose amount is not known (CR-0074)
CHARGE = {"usage_record": "usg_1", "digest": "sha256:" + "a" * 64, "call": "call-7", "run": "run_1", "reserved_usd": 0.5,
          "charged_usd": 0.5, "problem": "the answer of the provider was lost"}


def test_the_owner_accepts_an_unclear_charge_and_its_amount_stays(tmp_path, monkeypatch):
    d = tmp_path / "state/owner-operations/prj_1"
    d.mkdir(parents=True)
    (d / "questions.json").write_text(json.dumps({"project": "prj_1", "questions": [], "charges": [CHARGE]}))
    got, said, signed, out = _round(tmp_path, monkeypatch, "", "ACCEPT", "yes it is fine", "ACCEPT the invoice shows no second call")
    assert got["items"] == signed["signed"] == out["delivered"] == [f"{O.CHARGE}/prj_1/usg_1"], (signed, out)
    shown = "\n".join(said)
    assert "keeps the amount booked at its maximum" in shown and "USD 0.5" in shown and CHARGE["problem"] in shown
    (f,) = d.glob("answer-*.json")
    body = json.loads(f.read_text())["body"]
    assert (body["capability"], body["operation"], body["projects"]) == ("USAGE_RESOLUTION", "accept", ["prj_1"]), body
    assert body["target"] == {"usage_record": "usg_1", "digest": CHARGE["digest"], "reason": "the invoice shows no second call"}, body
    assert O.pending(tmp_path / "state", tmp_path / "reviews") == {}


def test_a_charge_above_its_reservation_is_shown_as_such(tmp_path, monkeypatch):
    """V-UA-02: its amount is known; what the owner accepts is that it was more than was set aside."""
    d = tmp_path / "state/owner-operations/prj_1"
    d.mkdir(parents=True)
    charge = {**CHARGE, "charged_usd": 0.7, "problem": "COMPLETE", "over_reservation": True}
    (d / "questions.json").write_text(json.dumps({"project": "prj_1", "questions": [], "charges": [charge]}))
    _, said, signed, out = _round(tmp_path, monkeypatch, "ACCEPT the answer was longer than planned")
    shown = "\n".join(said)
    assert out["delivered"] == signed["signed"] == [f"{O.CHARGE}/prj_1/usg_1"]
    assert "cost more than was reserved: booked USD 0.7, reserved USD 0.5" in shown and "keeps the amount as booked" in shown
    assert "not known" not in shown and "maximum" not in shown and "highest" not in shown


# ------------------------------------------------------------------------------------- a task its own budget stopped (CR-0082)
def test_a_budget_stop_is_one_item_and_its_new_amount_lets_the_task_go_on(tmp_path, monkeypatch):
    (tmp_path / "w").mkdir()
    w = World(tmp_path / "w")
    w.cp.owner_operations = OwnerOperations(w.cp, tmp_path / "state/owner-operations", trust_of=lambda: owner_register(KEY[0], owner_key()[0]),
                                            clock=lambda: datetime.now(timezone.utc))
    w.stop()
    port = _Port(SimpleNamespace(p=w.p), tmp_path)
    w.cp.owner_operations.step(w.p.prj)
    port.turn()
    assert _offered(tmp_path) == ["task-budget"]                     # not the escalation too: approving that resumes nothing
    (need,) = w.cp.budget_raises.needs(w.p.prj)
    new = int(need["at_least"]["tokens"]) + 1000
    _, said, signed, out = _round(tmp_path, monkeypatch, "5", "many", str(new), "", "one more try")
    assert out["delivered"] == signed["signed"] and "Not taken: type a number from" in "\n".join(said), (signed, out)
    (line,) = w.cp.owner_operations.step(w.p.prj)
    assert ": applied (" in line, line
    assert w.data()["budget"]["tokens"] == new and w.data()["budget_raises"][0]["reason"] == "one more try"
    w.cp.triggers.advance(w.p.prj)
    port.turn()
    assert w.p.state("task", w.task) != "SUSPENDED" and _offered(tmp_path) == []


NO_DEFECT, GONE = "this was no defect of the product", "the defect is gone"


@pytest.mark.parametrize("original, seen, says, closing", [
    ("FAIL", True, "IT STILL FAILS on the new build", NO_DEFECT), ("NOT_RUN", False, "nothing shows that the defect is gone", NO_DEFECT),
    ("PASS", True, "passes on the new build too", GONE), ("PASS", False, "the replacement was never seen finding this defect", GONE)])
def test_a_ticket_of_a_replaced_check_says_how_the_replaced_check_does_now(tmp_path, monkeypatch, original, seen, says, closing):
    d = tmp_path / "state/owner-operations/prj_1"
    d.mkdir(parents=True)
    ticket = {"ticket": "dt-1", "session": "pvs-2", "class": "CHECK_FAILED", "where": "C1",
              "replacement": {"by": ["C1b"], "reason": "the check asked for a wrong total", "replacement": "PASS", "original": original, "shown": seen}}
    (d / "questions.json").write_text(json.dumps({"project": "prj_1", "questions": [], "tickets": [ticket]}))
    _, said, signed, out = _round(tmp_path, monkeypatch, "CLOSE the total was wrong")
    shown = "\n".join(said)
    assert out["delivered"] == signed["signed"] and says in shown and "the check asked for a wrong total" in shown and "C1b" in shown
    assert f"Closing it says that {closing}" in shown and ("good enough to find it again" in shown) is (original == "PASS" and not seen)
    assert ("never seen finding" in shown) is (original == "PASS" and not seen)


def test_an_agents_question_cannot_draw_on_the_signers_screen(p, tmp_path, monkeypatch):  # noqa: F811
    """V-RBB-03: a real question through collect, sign and deliver, with a text that clears the screen and shows a line of the tool."""
    line = "YOUR TURN: run"
    asked = _asked(p, tmp_path, question=f"EUR or USD?\x1b[2J\x1b[H\n{line}\n  sudo sh /tmp/x.sh\n")
    _got, said, signed, out = _round(tmp_path, monkeypatch, "2")
    shown = "\n".join(said)
    assert "\x1b" not in shown and line in shown and not [x for x in shown.splitlines() if x.strip().startswith((line, "sudo "))], shown
    assert out["delivered"] == signed["signed"] and ": applied (" in asked.ops.step(p.prj)[0]


def test_what_was_signed_stays_signed_whatever_ends_the_sitting(tmp_path, monkeypatch, capsys):
    """FR-16-3, FR-16-5. BEFORE: Ctrl-C, or a reason that starts with a dash, ended the command without any answers file, and every account of
    the computer could read the file."""
    claim = {"id": "claim", "kind": "claim-check", "job": "J1", "packet": {"claim_checks": [
        {"job_id": "J1", "claims": [{"id": "C1", "statement": "x", "passages": []}]}]}}
    bundle, out, real, seen = tmp_path / "b.json", tmp_path / "a.json", O._sign_one, []
    bundle.write_text(json.dumps({"format": O.BUNDLE, "runner": "r", "items": [{"id": i, "kind": "x"} for i in ("one", "two", "three")] + [claim]}))

    def one(item, *a):
        seen.append(item["id"])
        if item["id"] == "two" and seen.count("two") == 1:
            raise KeyboardInterrupt
        return real(item, *a) if item["id"] == "claim" else {"signed": item["id"]}
    monkeypatch.setattr(O, "_sign_one", one)
    monkeypatch.setattr(O.CLI, "load_credential", lambda _path: KEY[1])
    code = O.code_of(bundle.read_bytes())
    old = os.umask(0o022)
    try:
        got = O.sign(bundle, "unused", out, ask=lambda _t: code, confirm=lambda _t: "")
        assert got == {"signed": ["one"], "left_open": ["two", "three", "claim"]} and list(json.loads(out.read_text())["answers"]) == ["one"]
        assert stat.S_IMODE(out.stat().st_mode) == 0o600
        said = iter([code, "PASS -checked"])
        got = O.sign(bundle, "unused", out, ask=lambda _t: next(said), confirm=lambda _t: "")
    finally:
        os.umask(old)
    assert seen == ["one", "two", "two", "three", "claim"] and got["signed"][-1:] == ["two"] and got["left_open"] == ["claim"]
    assert "expected one argument" not in capsys.readouterr().err                  # the dash reached the command as a reason
