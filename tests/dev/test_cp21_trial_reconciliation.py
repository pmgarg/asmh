"""Checkpoint 21 cold review 2 N2-08: the reconciliation record of a kept real-model trial is AUTHENTICATED.

Before: kvm_real_model_trial read ``<state>/reconciliation.json`` (or $ASMH_RESUME_RECONCILIATION) as plain JSON and
trial_resume accepted its environment changes and ``lost_process_charged_usd`` (0 up to the allowance) in place of the
lost process's full allowance: anyone who could write the runner's disk, without the trial-state key, could lower the
charged spend. Now the record is signed by an ACTIVE registered owner key (INDEPENDENT_VERIFIER / OWNER_APPROVER),
verified through ReviewerTrust as the person's source and test reviews are, after the person typed the confirmation
phrase shown with the change (``tools/reviewer_cli.py reconcile``), and bound to the reservation, project, generation
and the MAC of the exact identity record it answers. Unsigned, edited, foreign-trial and replayed records are refused;
without a signed record a lost process is charged its whole allowance.

Plain directories only (no Docker, KVM or model call); synthetic keys under tmp_path."""
from __future__ import annotations

import inspect
import json
import sys
from pathlib import Path

import pytest

from asmh.evals import trial_resume as TR
from asmh.evals.reviewers import (OWNER_APPROVER, RELEVANCE_REVIEWER, ReviewerRegister, ReviewerTrust,
                                  load_credential, provision)
from tests.dev.test_cp20_trial_identity import (OWNER, PRJ, RES, _reconciliation, carry_bytes, env, refused, reseal,
                                                resume, sign_raw, suspended)
from tests.dev.test_cp20_trial_identity import owner_key, runner_key_file  # noqa: F401 (autouse fixtures)

ROOT = Path(__file__).resolve().parents[2]


def lost_trial(d: Path, *, budget=5.0, charged=1.0, dispatch=3.0) -> dict:
    """A trial whose resumed process (allowance `dispatch`) was lost abruptly: the record is RUNNING."""
    suspended(d, budget=budget, charged=charged)
    resume(d, dispatch_budget_usd=dispatch)
    rec = TR.read_record(d)
    assert rec["status"] == TR.RUNNING and rec["process"]["allowance_usd"] == dispatch
    return rec


def _cli():
    sys.path.insert(0, str(ROOT / "tools"))
    import reviewer_cli
    return reviewer_cli


# ------------------------------------------------------------------ the charge of a lost process
def test_a_plain_json_reconciliation_can_no_longer_lower_a_lost_process_charge(tmp_path):
    d = tmp_path / "s"
    rec = lost_trial(d)
    plain = {"format": "asmh-trial-reconciliation/1", "reservation": RES, "project_id": PRJ,
             "generation": rec["generation"], "reason": "it spent nothing", "by": "owner", "accept": {},
             "lost_process_charged_usd": 0.0}
    refused(d, "unsigned plain JSON", reconciliation=plain)
    refused(d, "not a signed", reconciliation={**plain, "format": TR.RECONCILIATION_FORMAT})
    refused(d, "not a signed", reconciliation={"body": _reconciliation(rec, lost=0.0)["body"]})   # no signature
    r = resume(d)                                                    # no signed record: the whole allowance
    assert r.recovery == TR.ABRUPT_PROCESS_LOSS and r.unaccounted_usd == 3.0 and r.charged_usd == 4.0


def test_only_a_signed_record_lowers_the_charge_and_an_edit_after_signing_is_refused(tmp_path):
    d = tmp_path / "s"
    rec = lost_trial(d)
    ok = _reconciliation(rec, lost=0.4)
    edited = {**ok, "body": {**ok["body"], "lost_process_charged_usd": 0.0}}
    refused(d, "no confirmation for its exact content", reconciliation=edited)
    edited["confirmation"] = {"phrase": TR.reconciliation_phrase(edited["body"]), "method": "interactive"}
    refused(d, "signature invalid", reconciliation=edited)
    refused(d, "signature invalid", reconciliation={**ok, "signature": "hmac-sha256:" + "0" * 64})
    r = resume(d, reconciliation=ok)
    assert r.unaccounted_usd == 0.4 and r.charged_usd == 1.4
    log = r.record["reconciliations"][-1]
    assert log["lost_process_charged_usd"] == 0.4 and log["signer"] == {
        "identity": OWNER["cred"].identity, "role": OWNER["cred"].role, "key_id": OWNER["cred"].key_id}
    assert r.record["history"][-1]["unaccounted_usd"] == 0.4


def test_a_reconciliation_needs_an_active_registered_owner_key(tmp_path):
    d = tmp_path / "s"
    rec = lost_trial(d)
    ok = _reconciliation(rec, lost=0.0)
    refused(d, "no reviewer register", reconciliation=ok, trust=None)
    revoked = ReviewerTrust(OWNER["trust"].register.revoke(OWNER["cred"].key_id, "test: key withdrawn"),
                            [OWNER["cred"]])
    refused(d, "revoked", reconciliation=ok, trust=revoked)
    stranger = tmp_path / "stranger.cred"                            # a valid key the register does not hold
    provision(stranger, "someone-else", OWNER_APPROVER)
    other = load_credential(stranger)
    body = {**ok["body"], "reviewer": {"identity": other.identity, "role": other.role, "key_id": other.key_id}}
    refused(d, "not registered", reconciliation=sign_raw(body, other))
    rel = tmp_path / "rel.cred"                                      # a registered key in a non-owner role
    entry = provision(rel, "relevance-signer", RELEVANCE_REVIEWER)
    rc = load_credential(rel)
    trust = ReviewerTrust(ReviewerRegister([OWNER["entry"], entry]), [OWNER["cred"], rc])
    body = {**ok["body"], "reviewer": {"identity": rc.identity, "role": rc.role, "key_id": rc.key_id}}
    refused(d, "owner key", reconciliation=sign_raw(body, rc), trust=trust)
    with pytest.raises(TR.TrialStateError, match="cannot sign"):
        TR.sign_reconciliation(body, rc, lambda s: TR.reconciliation_phrase(body))
    with pytest.raises(TR.TrialStateError, match="owner key"):
        TR.reconciliation_body(rec, accept={}, reason="x", identity=rc.identity, role=rc.role, key_id=rc.key_id)
    assert resume(d, reconciliation=ok).unaccounted_usd == 0.0


def test_nothing_is_signed_without_the_exact_confirmation_phrase(tmp_path):
    d = tmp_path / "s"
    rec = lost_trial(d)
    c = OWNER["cred"]
    body = TR.reconciliation_body(rec, accept={}, reason="spent nothing", identity=c.identity, role=c.role,
                                  key_id=c.key_id, lost_process_charged_usd=0.25)
    shown = []
    with pytest.raises(TR.TrialStateError, match="did not confirm"):
        TR.sign_reconciliation(body, c, lambda s: shown.append(s) or "yes")
    assert "allowance USD 3.0; charged USD 0.25 (LOWERED by this signature)" in shown[0]
    assert TR.reconciliation_phrase(body) in shown[0]
    with pytest.raises(TR.TrialStateError, match="exceeds that process's allowance"):
        TR.reconciliation_body(rec, accept={}, reason="x", identity=c.identity, role=c.role, key_id=c.key_id,
                               lost_process_charged_usd=3.5)


# ------------------------------------------------------------------ foreign trial, stale or replayed record
def test_a_reconciliation_of_another_trial_or_state_is_refused(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    rec_a = lost_trial(a)
    TR.begin(b, reservation=RES, env=env(), budget_usd=5.0, process={"github_run": "9"})   # another kept state of
    TR.finalize(b, reservation=RES, outcome="AWAITING_HUMAN", charged_usd=1.0, project_id=PRJ,  # the same reservation,
                carry_bytes=carry_bytes())                                                   # project, generation
    resume(b, dispatch_budget_usd=3.0)
    assert TR.read_record(b)["generation"] == rec_a["generation"]
    for_a = _reconciliation(rec_a, lost=0.0)
    refused(b, "another state of the trial's identity record", reconciliation=for_a)
    other = tmp_path / "o"
    TR.begin(other, reservation=RES + "-other", env=env(), budget_usd=5.0, process={})
    TR.finalize(other, reservation=RES + "-other", outcome="AWAITING_HUMAN", charged_usd=1.0, project_id=PRJ,
                carry_bytes=carry_bytes())
    refused(a, "identity is never reconciled",
            reconciliation=_reconciliation(TR.read_record(other)))
    reseal(a, charged_usd=1.5)                                        # the record changed after it was signed
    refused(a, "another state of the trial's identity record", reconciliation=for_a)


def test_a_signed_reconciliation_applies_once_and_is_never_replayed(tmp_path):
    d = tmp_path / "s"
    rec = lost_trial(d)
    ok = _reconciliation(rec, lost=0.0)
    r = resume(d, reconciliation=ok, dispatch_budget_usd=2.0)
    assert r.unaccounted_usd == 0.0 and r.charged_usd == 1.0
    # the next process is lost too: the same record (same generation number never recurs) is refused
    refused(d, "stale or premature", reconciliation=ok)
    # even re-pointed at the new generation and record it answers another state (the lost process's allowance)
    refused(d, "another state", reconciliation={**ok, "body": {**ok["body"], "generation": r.record["generation"],
                                                                  "record_mac": r.record["mac"]},
                                                    "confirmation": {"phrase": TR.reconciliation_phrase(
                                                        {**ok["body"], "generation": r.record["generation"],
                                                         "record_mac": r.record["mac"]})}})
    again = resume(d)                                                 # nothing signed: the whole allowance again
    assert again.unaccounted_usd == 2.0 and again.charged_usd == 3.0


# ------------------------------------------------------------------ the owner's command
def test_the_reconcile_command_shows_the_change_and_signs_it_for_the_resume(tmp_path, capsys):
    d = tmp_path / "s"
    rec = suspended(d)
    new_harness = {"commit": "c" * 40, "tree": "e" * 40, "dirty": False}
    new = env(harness=new_harness)
    refused(d, "different environment", env=new)                      # leaves the change for the command
    req = json.loads((d / TR.RECONCILIATION_REQUEST).read_text())
    assert req["changes"] == {"harness": {"from": rec["harness"], "to": new_harness}}
    cred_file = tmp_path / "owner-config" / "owner.cred"
    shown = []

    def confirm(summary):
        shown.append(summary)
        return summary.rsplit("Type exactly: ", 1)[1].strip()
    cli = _cli()
    assert cli.main(["reconcile", "--state", str(d), "--credential-file", str(cred_file), "--reason",
                     "harness fix merged while the trial waited"], confirm=confirm) == 0
    assert f"from {json.dumps(rec['harness'], sort_keys=True)}" in shown[0]
    assert f"to   {json.dumps(new_harness, sort_keys=True)}" in shown[0]
    signed = json.loads((d / "reconciliation.json").read_text())
    assert signed["body"]["accept"] == req["changes"] and signed["body"]["record_mac"] == rec["mac"]
    # never overwritten
    assert cli.main(["reconcile", "--state", str(d), "--credential-file", str(cred_file), "--reason", "x"],
                    confirm=confirm) == 2
    assert "exists" in capsys.readouterr().err
    r = resume(d, env=new, reconciliation=signed)
    assert r.reconciled == ("harness",) and r.record["harness"] == new_harness
    # the request now answers an older record: the command refuses it
    TR.finalize(d, reservation=RES, outcome="AWAITING_HUMAN", charged_usd=0.1, project_id=PRJ,
                carry_bytes=carry_bytes())
    assert cli.main(["reconcile", "--state", str(d), "--credential-file", str(cred_file), "--reason", "x",
                     "--out", str(tmp_path / "again.json")], confirm=confirm) == 2
    assert "stale" in capsys.readouterr().err and not (tmp_path / "again.json").exists()


def test_the_reconcile_command_lowers_a_lost_charge_only_when_asked_and_refuses_an_empty_reconciliation(
        tmp_path, capsys):
    d = tmp_path / "s"
    lost_trial(d)
    cred_file = tmp_path / "owner-config" / "owner.cred"
    cli = _cli()

    def phrase(summary):
        return summary.rsplit("Type exactly: ", 1)[1].strip()
    out = tmp_path / "r.json"
    assert cli.main(["reconcile", "--state", str(d), "--credential-file", str(cred_file), "--reason", "x",
                     "--out", str(out)], confirm=phrase) == 2
    assert "nothing to reconcile" in capsys.readouterr().err and not out.exists()
    assert cli.main(["reconcile", "--state", str(d), "--credential-file", str(cred_file), "--reason", "x",
                     "--lost-process-charged-usd", "9", "--out", str(out)], confirm=phrase) == 2
    assert "exceeds" in capsys.readouterr().err and not out.exists()
    assert cli.main(["reconcile", "--state", str(d), "--credential-file", str(cred_file), "--reason",
                     "provider console shows USD 0.30 for the lost process", "--lost-process-charged-usd", "0.3",
                     "--out", str(out)], confirm=lambda s: "no") == 2
    assert not out.exists()
    assert cli.main(["reconcile", "--state", str(d), "--credential-file", str(cred_file), "--reason",
                     "provider console shows USD 0.30 for the lost process", "--lost-process-charged-usd", "0.3",
                     "--out", str(out)], confirm=phrase) == 0
    r = resume(d, reconciliation=json.loads(out.read_text()))
    assert r.unaccounted_usd == 0.3 and r.charged_usd == 1.3


# ------------------------------------------------------------------ the real-model trial's wiring
def test_the_real_model_trial_verifies_the_reconciliation_against_the_reviewer_register():
    import tests.dev.kvm_real_model_trial as K
    assert K._reconciliation_trust(None) is None
    trust = K._reconciliation_trust({"body": {}})
    assert isinstance(trust, ReviewerTrust)
    src = inspect.getsource(K._open_generation)
    assert "reconciliation=rec_doc" in src and "trust=_reconciliation_trust(rec_doc)" in src
