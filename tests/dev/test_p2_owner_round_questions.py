"""The owner's signing round carries an agent's blocking question (RUN-05): collect on the runner, one number typed on the owner's machine,
deliver, and the run applies the answer."""
from __future__ import annotations

import json
import re
import sys
from datetime import datetime, timezone

import pytest

from asmh.sched.api import OwnerOperations
from tests.dev.owner_signing import owner_key, owner_register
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
