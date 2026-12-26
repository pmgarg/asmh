"""The owner's signing round carries an agent's blocking question (RUN-05): collect on the runner, one number typed on the owner's machine,
deliver, and the run applies the answer."""
from __future__ import annotations

import json
import os
import re
import sys
from datetime import datetime, timezone

import pytest

from asmh.core.api import sign_data_statement
from asmh.evals.api import DataAdmissionChannel
from asmh.evals.reviewers import ReviewerRegister, ReviewerTrust
from asmh.sched.api import OwnerOperations
from tests.dev.k5_fixtures import typed_phrase
from tests.dev.owner_signing import owner_key, owner_register
from tests.dev.test_cp27_phase1_data_admission import _world
from tests.dev.test_ir2_run05_owner_answers import KEY, Asked
from tests.dev.test_p2_real_trial_people import ROOT
from tests.dev.test_req_proposals import p, store  # noqa: F401 (fixtures)

sys.path.insert(0, str(ROOT / "tools"))
import owner_round as O  # noqa: E402


@pytest.fixture
def waiting(p, tmp_path):  # noqa: F811
    asked = Asked(p, tmp_path)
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
