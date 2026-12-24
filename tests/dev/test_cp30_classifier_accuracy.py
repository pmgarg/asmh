"""Checkpoint 30 D6, owner decision 9 (approved 2026-12-23; FR-VR-08 / AT-FR-VR-08, FR-SM-04 / S1.9.5): the
failure-classifier accuracy acceptance, tools/classifier_accuracy.py.

PASS only when >= 20 REAL recorded failures carry the owner's blind label and the system's recorded class equals the
label on >= 80% of them; n < 20 BLOCKED; otherwise FAIL. Thresholds are decision 9's constants, fixed before results.

Zero cost, synthetic only: the run archives are written by the production archive writer (asmh.evals.run_archive
write_archive, sealed and committed in this test's own inventory, seal key and witness under tmp_path) from synthetic
task projections; the owner's key is a synthetic SSH-ED25519 OWNER_APPROVER key in a test register under tmp_path,
signed through the real reviewer_cli flow with the confirmation phrase. Never the real register's key.

Trust anchors and probes: ABSENT (no committed archive / no labels), EMPTY (an empty label set, an archive root with
no failure), OLDER COPY (labels the owner signed for an earlier export used with a new one), ALTERED TOGETHER WITH ITS
OWN METADATA (sealed answers changed and the packet's commitment recomputed to match), ALTERNATE PATH/ROOT (an archive
copied into the root that the runner's inventory never committed; a key that is not the register's OWNER_APPROVER)."""
from __future__ import annotations

import json
import os
import random
import shutil
import sys
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.core.api import PolicyDenied, ValidationError
from asmh.evals import run_archive as RA
from asmh.evals.reviewers import (INDEPENDENT_VERIFIER, OWNER_APPROVER, REGISTER_FORMAT, ReviewerRegister,
                                  ReviewerTrust, _provision_ssh)
from asmh.verify.recovery_qualification import RECOVERY_CLASSES

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import classifier_accuracy as CA  # noqa: E402
import reviewer_cli  # noqa: E402

PRJ = "prj_01J00000000000000000000001"
PHRASE = lambda s: s.rsplit("Type exactly: ", 1)[1].strip()          # noqa: E731 - the owner types the phrase


@pytest.fixture(autouse=True)
def runner(tmp_path, monkeypatch):
    """This test's runner seal key, inventory and witness (never the real runner's)."""
    monkeypatch.setenv(RA.SEAL_KEY_ENV, str(tmp_path / "runner-config" / "asmh" / "run-archive-seal.key"))
    monkeypatch.setenv(RA.WITNESS_ENV, str(tmp_path / "runner-state" / "witness.json"))
    return tmp_path


class _Store:
    def __init__(self, rows):
        self.rows = [SimpleNamespace(**r) for r in rows]

    @contextmanager
    def read(self):
        yield SimpleNamespace(projections=SimpleNamespace(list=lambda: list(self.rows)),
                              events=SimpleNamespace(since=lambda *_a, **_k: []))

    def iter_events(self):
        return iter(())


def _task(i, system_class, observed="run:LOCAL_DEFECT"):
    key = f"failure:{PRJ}:tsk_{i:04d}:1"
    return {"entity_type": "task", "entity_id": f"tsk_{i:04d}", "state": "FAILED_RETRYABLE", "version": 3,
            "last_seq": 10 + i,
            "data": {"project_id": PRJ, "kind": "BUILD",
                     "last_failure": {"key": key, "attempt": 1, "run_id": f"run_{i:04d}", "candidate": f"c{i:04d}",
                                      "source": "run", "observed": [observed]},
                     "current_diagnosis": {"failure_key": key, "classifier_calibrated": False, "confidence": 0.9,
                                           "labels": [{"label": "secret-hint", "source": "AGENT"}],
                                           "result": {"recovery_class": system_class,
                                                      "recovery_action": "REPAIR"}}}}


def _archive(tmp, name, n, system_class="LOCAL_DEFECT", start=0, **kw):
    rows = [_task(start + i, system_class, **kw) for i in range(n)]
    rows.append({"entity_type": "task", "entity_id": "tsk_ok", "state": "SUCCEEDED", "version": 1, "last_seq": 1,
                 "data": {"project_id": PRJ, "kind": "BUILD"}})            # not a failure
    return RA.write_archive(tmp / "archive", name, _Store(rows), PRJ, None, {})


def _keys(tmp):
    out = {}
    for ident, role in (("the-owner", OWNER_APPROVER), ("a-verifier", INDEPENDENT_VERIFIER)):
        p = tmp / "keys" / f"{ident}.cred"
        p.parent.mkdir(parents=True, exist_ok=True)
        out[ident] = (_provision_ssh(p, ident, role, now=None, passphrase=""), p)
    reg = tmp / "register.json"
    reg.write_text(json.dumps({"format": REGISTER_FORMAT, "entries": [e for e, _ in out.values()]}))
    return out, reg


def _export(tmp, name="out"):
    cases, problems = CA.failure_cases([tmp / "archive"])
    assert problems == [], problems
    packet, sealed = CA.make_packet(cases, heads={}, rng=random.Random(7))
    CA.write_export(tmp / name, packet, sealed)
    return tmp / name


def _sign(tmp, out, labels, ident="the-owner", name="signed.json"):
    keys, reg = _keys(tmp) if not (tmp / "register.json").exists() else (None, tmp / "register.json")
    lab = tmp / f"labels-{name}"
    lab.write_text(json.dumps(labels))
    dest = tmp / name
    rc = reviewer_cli.main(["classifier-labels", "--packet", str(out / "packet.json"), "--labels", str(lab),
                            "--credential-file", str(tmp / "keys" / f"{ident}.cred"), "--out", str(dest)],
                           confirm=PHRASE)
    return rc, dest, reg


def _labels(out, correct, n):
    """The owner's labels: `correct` of the first `n` cases agree with the system, the rest do not."""
    answers = json.loads((out / "sealed-answers.json").read_text())["answers"]
    ids = sorted(answers)[:n]
    other = lambda c: next(x for x in RECOVERY_CLASSES if x != c)                 # noqa: E731
    return {cid: (answers[cid] if i < correct else other(answers[cid])) for i, cid in enumerate(ids)}


def _compute(tmp, out, signed, reg, **kw):
    return CA.main(["compute", "--packet", str(out / "packet.json"), "--answers", str(out / "sealed-answers.json"),
                    "--signed-labels", str(signed), "--register", str(reg), "--out", str(tmp / "report.json"), *kw.get(
                        "extra", ())])


def _report(tmp):
    return json.loads((tmp / "report.json").read_text())


# ------------------------------------------------------------------------------------------- the verdicts
def test_sixteen_of_twenty_correct_passes(tmp_path, capsys):
    _archive(tmp_path, "r1", 12)
    _archive(tmp_path, "r2", 8, start=100)
    out = _export(tmp_path)
    rc, signed, reg = _sign(tmp_path, out, _labels(out, 16, 20))
    assert rc == 0
    assert _compute(tmp_path, out, signed, reg, extra=("--commitment", str(out / "commitment.json"))) == 0
    r = _report(tmp_path)
    assert (r["n"], r["correct"], r["accuracy"], r["verdict"]) == (20, 16, 0.8, "PASS"), r  # AT-FR-VR-08: POSITIVE sixteen-of-twenty-owner-labels-pass-decision-9
    assert r["acceptance"] == {"min_cases": 20, "min_accuracy": 0.8, "decision": CA.DECISION_9_REF}
    assert r["labelled_by"] == "the-owner" and r["cases"] == 20


def test_fifteen_of_twenty_correct_fails(tmp_path, capsys):
    _archive(tmp_path, "r1", 20)
    out = _export(tmp_path)
    rc, signed, reg = _sign(tmp_path, out, _labels(out, 15, 20))
    assert rc == 0
    assert _compute(tmp_path, out, signed, reg) == 1
    r = _report(tmp_path)
    assert (r["n"], r["correct"], r["verdict"]) == (20, 15, "FAIL"), r  # AT-FR-VR-08: NEGATIVE fifteen-of-twenty-fails-decision-9


def test_nineteen_labelled_failures_are_blocked_even_when_all_agree(tmp_path, capsys):
    _archive(tmp_path, "r1", 19)
    out = _export(tmp_path)
    rc, signed, reg = _sign(tmp_path, out, _labels(out, 19, 19))
    assert rc == 0
    assert _compute(tmp_path, out, signed, reg) == 3
    r = _report(tmp_path)
    assert (r["n"], r["correct"], r["verdict"]) == (19, 19, "BLOCKED"), r  # AT-FR-VR-08: NEGATIVE nineteen-labelled-failures-blocked
    # and 25 exported but only 19 labelled: the unlabelled six are not counted, still BLOCKED
    _archive(tmp_path, "r2", 6, start=200)
    out2 = _export(tmp_path, "out2")
    rc, signed2, _ = _sign(tmp_path, out2, _labels(out2, 19, 19), name="signed2.json")
    assert rc == 0 and _compute(tmp_path, out2, signed2, reg) == 3
    assert (_report(tmp_path)["unlabelled"], _report(tmp_path)["verdict"]) == (6, "BLOCKED")
    # EMPTY: an empty label set is never signed
    rc, _, _ = _sign(tmp_path, out2, {}, name="empty.json")
    assert rc == 2 and not (tmp_path / "empty.json").exists()


# ------------------------------------------------------------------------------------------- the bindings
def test_labels_altered_after_signing_are_refused(tmp_path, capsys):
    _archive(tmp_path, "r1", 20)
    out = _export(tmp_path)
    rc, signed, reg = _sign(tmp_path, out, _labels(out, 15, 20))
    assert rc == 0
    doc = json.loads(signed.read_text())
    answers = json.loads((out / "sealed-answers.json").read_text())["answers"]
    flip = next(c for c, v in doc["body"]["labels"].items() if v != answers[c])
    doc["body"]["labels"][flip] = answers[flip]                      # 15/20 -> 16/20 after the owner signed
    signed.write_text(json.dumps(doc))
    packet = json.loads((out / "packet.json").read_text())
    trust = ReviewerTrust(ReviewerRegister.load(reg))
    # the production signature check the tool uses (ReviewerTrust.verify, OWNER_APPROVER entry of the register)
    with pytest.raises(PolicyDenied, match="signature invalid"):  # AT-FR-VR-08: NEGATIVE labels-altered-after-signing-refused
        trust.verify(doc["signer"]["identity"], OWNER_APPROVER, doc["signer"]["key_id"], doc["body"], doc["signature"],
                     "classifier labels")
    with pytest.raises(PolicyDenied, match="signature invalid"):
        CA.import_labels(packet, doc, trust)
    assert _compute(tmp_path, out, signed, reg) == 2 and "signature invalid" in capsys.readouterr().err
    # a label added (a case the owner left out) is refused the same way
    doc["body"]["labels"][flip] = json.loads((tmp_path / "labels-signed.json").read_text())[flip]
    CA.import_labels(packet, doc, trust)                             # restored: verifies again
    # ALTERNATE ROOT: the same labels signed with a key that is not the register's OWNER_APPROVER are refused, both
    # at signing (the CLI) and at import (a record re-labelled as the owner's)
    rc, _, _ = _sign(tmp_path, out, _labels(out, 15, 20), ident="a-verifier", name="by-verifier.json")
    assert rc == 2 and "OWNER_APPROVER" in capsys.readouterr().err
    forged = {**doc, "signer": {"identity": "a-verifier", "key_id": doc["signer"]["key_id"]},
              "body": {**doc["body"], "labelled_by": "a-verifier"}}
    with pytest.raises(PolicyDenied):
        CA.import_labels(packet, forged, trust)
    # ABSENT: a register without the owner's key verifies nothing
    empty = tmp_path / "empty-register.json"
    empty.write_text(json.dumps({"format": REGISTER_FORMAT, "entries": []}))
    with pytest.raises(PolicyDenied):
        CA.import_labels(packet, doc, ReviewerTrust(ReviewerRegister.load(empty)))


def test_system_answers_changed_after_export_are_refused(tmp_path, capsys):
    _archive(tmp_path, "r1", 20)
    out = _export(tmp_path)
    rc, signed, reg = _sign(tmp_path, out, _labels(out, 15, 20))
    assert rc == 0
    packet = json.loads((out / "packet.json").read_text())
    sealed = json.loads((out / "sealed-answers.json").read_text())
    labels = json.loads(signed.read_text())["body"]["labels"]
    wrong = [c for c in labels if labels[c] != sealed["answers"][c]]
    changed = {**sealed, "answers": {**sealed["answers"], **{c: labels[c] for c in wrong}}}     # now 20/20
    trust = ReviewerTrust(ReviewerRegister.load(reg))
    with pytest.raises(PolicyDenied, match="commitment made at export"):  # AT-FR-VR-08: NEGATIVE system-answers-changed-after-export-refused
        CA.compute(packet, changed, json.loads(signed.read_text()), trust)
    # ALTERED TOGETHER WITH ITS OWN METADATA: the commitment recomputed into the packet -> not the packet the owner
    # signed
    repacked = {**packet, "answers_commitment": CA.commitment_of(changed)}
    with pytest.raises(PolicyDenied, match="another packet"):
        CA.compute(repacked, changed, json.loads(signed.read_text()), trust)
    # ... and a new salt with the old answers does not open the commitment either
    with pytest.raises(PolicyDenied):
        CA.compute(packet, {**sealed, "salt": "00" * 32}, json.loads(signed.read_text()), trust)
    # thresholds edited in the packet are refused before anything is counted
    with pytest.raises(ValidationError, match="decision 9"):
        CA.compute({**packet, "acceptance": {**packet["acceptance"], "min_cases": 10}}, sealed,
                   json.loads(signed.read_text()), trust)
    # OLDER COPY: labels signed for an earlier export are refused with a new export of the same failures
    out2 = _export(tmp_path, "out2")
    assert _compute(tmp_path, out2, signed, reg) == 2 and "another packet" in capsys.readouterr().err
    # unchanged: the real result stands
    assert CA.compute(packet, sealed, json.loads(signed.read_text()), trust)["verdict"] == "FAIL"


# ------------------------------------------------------------------------------------------- blindness and source
def test_the_packet_leaks_no_classification(tmp_path):
    _archive(tmp_path, "r1", 20, system_class="ARCHITECTURAL_LIMIT", observed="run:ENVIRONMENT")
    out = _export(tmp_path)
    packet_text = (out / "packet.json").read_text()
    packet = json.loads(packet_text)
    sealed = json.loads((out / "sealed-answers.json").read_text())
    cases_text = json.dumps(packet["cases"])
    assert "ARCHITECTURAL_LIMIT" not in cases_text and packet_text.count("ARCHITECTURAL_LIMIT") == 1, packet_text  # AT-FR-VR-08: NEGATIVE packet-leaks-no-system-classification
    for leak in ("recovery_class", "recovery_action", "current_diagnosis", "confidence", "secret-hint", "REPAIR",
                 "failure_key", "failure:", sealed["salt"], "system_class"):
        assert leak not in packet_text, leak
    assert all(set(c) <= set(CA.CASE_KEYS) for c in packet["cases"])
    # ids shuffled: F-numbered, not in the archive's task order
    assert [c["case_id"] for c in packet["cases"]] == [f"F{i:02d}" for i in range(1, 21)]
    assert [c["task_id"] for c in packet["cases"]] != sorted(c["task_id"] for c in packet["cases"])
    assert os.stat(out / "sealed-answers.json").st_mode & 0o077 == 0
    # a packet carrying more than the evidence is not a blind packet
    with pytest.raises(ValidationError, match="not blind"):
        CA.check_packet({**packet, "cases": [{**packet["cases"][0], "system_class": "X"}] + packet["cases"][1:]})


def test_only_committed_sealed_archives_count_and_a_hidden_failure_refuses_the_export(tmp_path, capsys):
    d = _archive(tmp_path, "r1", 5)
    _archive(tmp_path, "r2", 3, start=100)
    assert CA.main(["count", "--archive-root", str(tmp_path / "archive")]) == 0
    assert json.loads(capsys.readouterr().out)["real_failures"] == 8
    # ALTERNATE PATH: an archive copied in that the inventory never committed is not counted
    shutil.copytree(d, tmp_path / "archive" / "run-copied")
    cases, problems = CA.failure_cases([tmp_path / "archive"])
    assert len(cases) == 8 and problems == []
    # a committed archive removed (its failures hidden): the export is refused, never a smaller corpus
    shutil.rmtree(tmp_path / "archive" / "run-r2")
    assert CA.main(["export", "--archive-root", str(tmp_path / "archive"), "--out-dir", str(tmp_path / "o")]) == 2
    assert "missing" in capsys.readouterr().err and not (tmp_path / "o").exists()
    # a committed archive altered (a diagnosis rewritten): refused
    p = d / "projections.jsonl"
    p.write_text(p.read_text().replace("LOCAL_DEFECT", "REGRESSION"))
    _, problems = CA.failure_cases([tmp_path / "archive"])
    assert any("run-r1" in x for x in problems), problems
    # ABSENT / EMPTY: no archive root, or a root with no failure, exports nothing
    _, problems = CA.failure_cases([tmp_path / "nowhere"])
    assert problems
    with pytest.raises(ValidationError, match="nothing exported"):
        CA.make_packet([])
