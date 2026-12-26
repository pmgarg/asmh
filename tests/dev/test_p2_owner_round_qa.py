"""The QA person's two answers (asmh.evals.qa_review, independent review CP33-IR04) through the owner's three commands
(tools/owner_round.py): the runtime manifest for the reviewer's own checks and the verdict on the finished run. Synthetic only."""
from __future__ import annotations

import json
import sys

import pytest

from asmh.evals import qa_review as Q
from tests.dev import test_cp33_independent_qa as I
from tests.dev import test_integration_flow as IF
from tests.dev.test_cp33_independent_qa import loaded, w  # noqa: F401 (fixtures)
from tests.dev.test_p2_real_trial_people import ROOT

sys.path.insert(0, str(ROOT / "tools"))
import owner_round as O  # noqa: E402


@pytest.fixture
def run(w, tmp_path):
    """A run that waits for its signed manifest: the channel keeps its folder where the trial keeps its reviews."""
    w.ch.dir = tmp_path / "state" / "requirement-review"
    w.ch.step(w.pv, w.prj)
    return w


def _qa(tmp_path, **kw):
    key = tmp_path / "qa.key"
    if not key.exists():
        key.write_bytes(IF._qa_key()[0].read_bytes())
        key.chmod(0o600)
        (tmp_path / "qa.key.pub").write_text(IF._qa_key()[1])
    return {"key": key, "suite": tmp_path / "suite.zip", "identity": IF.QA_HUMAN["id"], "use": "DEVELOPMENT", **kw}


def _round(tmp_path, qa, *answers):
    state, reviews = tmp_path / "state", tmp_path / "reviews"
    got = O.collect(state, reviews, "runner", tmp_path / "bundle.json", settle_s=0.0)
    signed = O.sign(tmp_path / "bundle.json", "/no/owner/key", tmp_path / "answers.json", ask=I.typed(got["code"], *answers), qa=qa)
    out = O.deliver(tmp_path / "bundle.json", tmp_path / "answers.json", state, reviews, "runner", tmp_path / "register.json")
    return got, signed, out


def test_the_manifest_is_signed_from_the_bundle_and_registered_by_the_waiting_run(run, tmp_path):
    name = f"qa-manifest/{run.prj}"
    got, signed, out = _round(tmp_path, _qa(tmp_path), "", "1,2")
    assert got["items"] == [name] and signed == {"signed": [name], "left_open": []}
    assert out == {"delivered": [name], "not_delivered": {}}
    assert "SENTINEL" not in (tmp_path / "bundle.json").read_text()          # what leaves the runner names no private check
    assert any("registered, signed by" in x for x in run.ch.step(run.pv, run.prj)) and run.pv.manifest_ready(run.prj)[0]
    assert not O.pending(tmp_path / "state", tmp_path / "reviews")


@pytest.mark.parametrize("missing", ["key", "suite"])
def test_without_the_qa_key_or_the_suite_the_item_stays_open(run, tmp_path, missing):
    _got, signed, out = _round(tmp_path, _qa(tmp_path, **{missing: None}))
    assert signed == {"signed": [], "left_open": [f"qa-manifest/{run.prj}"]} and out["delivered"] == []
    assert O.pending(tmp_path / "state", tmp_path / "reviews")


def test_a_manifest_for_another_suite_is_refused_by_the_run_and_asked_again_with_the_reason(run, tmp_path):
    other = {**I.SUITE, "checks": I.SUITE["checks"][:1]}
    _round(tmp_path, _qa(tmp_path, suite=I.write_zip(tmp_path / "other.zip", suite=other)), "", "1")
    run.ch.step(run.pv, run.prj)
    assert not run.pv.manifest_ready(run.prj)[0]
    O.collect(tmp_path / "state", tmp_path / "reviews", "runner", tmp_path / "again.json", settle_s=0.0)
    (item,) = json.loads((tmp_path / "again.json").read_text())["items"]
    assert "another acceptance suite" in item["refused_before"]


def test_the_verdict_on_the_finished_run_is_signed_for_exactly_its_packet(tmp_path):
    d = tmp_path / "state" / "requirement-review" / "prj_1" / Q.QA_DIR
    d.mkdir(parents=True)
    packet = I.evidence()
    (d / Q.VERDICT_PACKET_FILE).write_text(json.dumps(packet))
    got, signed, out = _round(tmp_path, _qa(tmp_path, suite=None), "PASS read the source and the session")
    assert got["items"] == signed["signed"] == out["delivered"] == ["qa-verdict/prj_1"]
    assert Q.verdict_problems(packet, json.loads((d / Q.VERDICT_FILE).read_text()), I.register()) == []
    assert not O.pending(tmp_path / "state", tmp_path / "reviews")
