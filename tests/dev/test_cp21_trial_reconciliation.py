"""Checkpoint 21 cold review 2 N2-08: the reconciliation record of a kept real-model trial is AUTHENTICATED.

Before: kvm_real_model_trial read ``<state>/reconciliation.json`` (or $ASMH_RESUME_RECONCILIATION) as plain JSON and
trial_resume accepted its environment changes and ``lost_process_charged_usd`` (0 up to the allowance) in place of the
lost process's full allowance: anyone who could write the runner's disk, without the trial-state key, could lower the
charged spend. Now the record is signed by an ACTIVE registered owner key (INDEPENDENT_VERIFIER / OWNER_APPROVER),
verified through ReviewerTrust as the person's source and test reviews are, after the person typed the confirmation
phrase shown with the change (``tools/reviewer_cli.py reconcile``), and bound to the reservation, project, generation
and the MAC of the exact identity record it answers. Unsigned, edited, foreign-trial and replayed records are refused;
without a signed record a lost process is charged its whole allowance.

Cold review 3 N3-04: the signer is the owner's OWNER_APPROVER key only (never INDEPENDENT_VERIFIER, which the source
review's SIGNER_ROLES admits), and the real-model trial verifies it against the reviewer register read from the
PROTECTED governance ref (the workflow's $ASMH_REVIEWER_REGISTER copy in the runner's temp directory), never the
dispatched checkout's governance/reviewers/register.json: a key added only to the checkout's register signs nothing,
and without the governance copy no reconciliation is verified (fail closed). The person's source review in the trial
reads the same governance copy.

Plain directories only (no Docker, KVM or model call); synthetic keys under tmp_path."""
from __future__ import annotations

import inspect
import json
import sys
from pathlib import Path

import pytest

from asmh.evals import trial_resume as TR
from asmh.evals.reviewers import (INDEPENDENT_VERIFIER, OWNER_APPROVER, REGISTER_FORMAT, RELEVANCE_REVIEWER,
                                  ReviewerRegister, ReviewerTrust, _provision_ssh, load_credential, provision)
from tests.dev.test_cp20_trial_identity import (OWNER, PRJ, RES, _reconciliation, carry_bytes, env, next_id, refused,
                                                reseal, resume, sign_raw, suspended)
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
def test_the_real_model_trial_verifies_the_reconciliation_against_the_reviewer_register(tmp_path, monkeypatch):
    import tests.dev.kvm_real_model_trial as K
    monkeypatch.delenv(TR.REVIEWER_REGISTER_ENV, raising=False)
    assert K._reconciliation_trust(None) is None                     # nothing to verify: no register needed
    gov = _write_register(tmp_path / "runner-temp" / "reviewer-register.json", [OWNER["entry"]])
    monkeypatch.setenv(TR.REVIEWER_REGISTER_ENV, str(gov))
    trust = K._reconciliation_trust({"body": {}})
    assert isinstance(trust, ReviewerTrust) and trust.register.entries == [OWNER["entry"]]
    src = inspect.getsource(K._open_generation)
    assert "reconciliation=rec_doc" in src and "trust=_reconciliation_trust(rec_doc)" in src
    # N3-04: no owner signature of the trial is verified against the dispatched checkout's register
    trial = (ROOT / "tests/dev/kvm_real_model_trial.py").read_text()
    assert 'ROOT / "governance/reviewers/register.json"' not in trial
    assert "_governance_register()" in inspect.getsource(K._source_review)
    assert "_governance_register()" in inspect.getsource(K._drive)


# ------------------------------------------------------------------ cold review 3 N3-04
def _write_register(path: Path, entries: list) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"format": REGISTER_FORMAT, "entries": list(entries)}))
    return path


def _ssh_key(tmp_path: Path, identity: str, role: str = OWNER_APPROVER):
    """An SSH-ED25519 reviewer key (verifiable from the register alone, as the owner's real key is): the trial's
    ReviewerTrust holds no credential."""
    path = tmp_path / f"{identity}.cred"
    entry = _provision_ssh(path, identity, role, now=None, passphrase="")
    return entry, load_credential(path)


def _signed_by(rec: dict, cred, lost: float | None = 0.0) -> dict:
    body = TR.reconciliation_body(rec, accept={}, reason="provider console shows no spend", identity=cred.identity,
                                  role=cred.role, key_id=cred.key_id, lost_process_charged_usd=lost)
    return TR.sign_reconciliation(body, cred, lambda summary: TR.reconciliation_phrase(body))


def test_only_the_owner_approver_role_reconciles_never_an_independent_verifier(tmp_path, capsys):
    """N3-04: INDEPENDENT_VERIFIER (a registered, ACTIVE key the source review accepts) is not an owner role: it can
    neither make, sign nor have verified a reconciliation; the source review's SIGNER_ROLES is unchanged."""
    from asmh.evals.source_review import SIGNER_ROLES
    assert TR.RECONCILIATION_SIGNER_ROLES == (OWNER_APPROVER,)
    assert INDEPENDENT_VERIFIER in SIGNER_ROLES and OWNER_APPROVER in SIGNER_ROLES     # another flow: unchanged
    d = tmp_path / "s"
    rec = lost_trial(d)
    iv_file = tmp_path / "iv-config" / "iv.cred"
    iv_entry = provision(iv_file, "owner-independent-verifier", INDEPENDENT_VERIFIER)
    iv = load_credential(iv_file)
    trust = ReviewerTrust(ReviewerRegister([OWNER["entry"], iv_entry]), [OWNER["cred"], iv])
    body = {**_reconciliation(rec, lost=0.0)["body"],
            "reviewer": {"identity": iv.identity, "role": iv.role, "key_id": iv.key_id}}
    refused(d, "owner key", reconciliation=sign_raw(body, iv), trust=trust)        # validly signed, wrong role
    with pytest.raises(TR.TrialStateError, match="cannot sign"):
        TR.sign_reconciliation(body, iv, lambda s: TR.reconciliation_phrase(body))
    with pytest.raises(TR.TrialStateError, match="owner key"):
        TR.reconciliation_body(rec, accept={}, reason="x", identity=iv.identity, role=iv.role, key_id=iv.key_id,
                               lost_process_charged_usd=0.0)
    out = tmp_path / "r.json"
    assert _cli().main(["reconcile", "--state", str(d), "--credential-file", str(iv_file), "--reason", "x",
                        "--lost-process-charged-usd", "0", "--out", str(out)],
                       confirm=lambda s: s.rsplit("Type exactly: ", 1)[1].strip()) == 2
    assert "OWNER_APPROVER" in capsys.readouterr().err and not out.exists()
    r = resume(d, trust=trust)                                         # unreconciled: the whole allowance
    assert r.unaccounted_usd == 3.0 and r.charged_usd == 4.0


def test_the_trial_verifies_against_the_governance_register_never_the_checkouts(tmp_path, monkeypatch):
    """N3-04: whoever can push the dispatched branch can add their own OWNER_APPROVER key to the checkout's
    governance/reviewers/register.json; the trial verifies against the governance ref's copy, so that key's
    reconciliation (lowering the lost process's charge to 0) is refused; the owner's governance-registered key is
    accepted. Pointing $ASMH_REVIEWER_REGISTER at the checkout is refused; so is a foreign register."""
    import tests.dev.kvm_real_model_trial as K
    owner_entry, owner = _ssh_key(tmp_path, "the-owner")
    mallory_entry, mallory = _ssh_key(tmp_path, "dispatcher")
    checkout = tmp_path / "checkout"                                   # the dispatched ref's work tree
    _write_register(checkout / "governance/reviewers/register.json", [owner_entry, mallory_entry])
    gov = _write_register(tmp_path / "runner-temp" / "reviewer-register.json", [owner_entry])
    monkeypatch.setattr(K, "ROOT", checkout)
    monkeypatch.setenv(TR.REVIEWER_REGISTER_ENV, str(gov))
    d = tmp_path / "s"
    rec = lost_trial(d)
    forged = _signed_by(rec, mallory)
    # the checkout's register would accept it (the attack before the fix) ...
    TR.verify_reconciliation(forged, rec, ReviewerTrust(ReviewerRegister.load(checkout / "governance/reviewers/"
                                                                                         "register.json")))
    # ... the trial's trust anchor does not
    refused(d, "not registered", reconciliation=forged, trust=K._reconciliation_trust(forged))
    # a foreign register (neither key) and the checkout's path refused
    foreign_entry, _ = _ssh_key(tmp_path, "someone-else")
    monkeypatch.setenv(TR.REVIEWER_REGISTER_ENV,
                       str(_write_register(tmp_path / "foreign" / "register.json", [foreign_entry])))
    refused(d, "not registered", reconciliation=_signed_by(rec, owner),
            trust=K._reconciliation_trust({"body": {}}))
    monkeypatch.setenv(TR.REVIEWER_REGISTER_ENV, str(checkout / "governance/reviewers/register.json"))
    with pytest.raises(TR.TrialStateError, match="inside the dispatched checkout"):
        K._reconciliation_trust(forged)
    monkeypatch.setenv(TR.REVIEWER_REGISTER_ENV, str(checkout / "governance" / ".." / "governance/reviewers/"
                                                     "register.json"))
    with pytest.raises(TR.TrialStateError, match="inside the dispatched checkout"):
        K._reconciliation_trust(forged)
    # the owner's key, registered on the governance ref, is accepted
    monkeypatch.setenv(TR.REVIEWER_REGISTER_ENV, str(gov))
    r = resume(d, reconciliation=_signed_by(rec, owner), trust=K._reconciliation_trust({"body": {}}))
    assert r.unaccounted_usd == 0.0 and r.charged_usd == 1.0
    # the person's source review in the trial reads the same governance copy
    monkeypatch.setenv("ASMH_SOURCE_REVIEW_DIR", str(tmp_path / "reviews"))
    port = K._source_review({})
    assert port.trust.register.entries == [owner_entry]
    assert port.trust.active("dispatcher", OWNER_APPROVER) is None


def test_without_the_governance_register_no_reconciliation_is_verified(tmp_path, monkeypatch):
    """N3-04 fail closed: a reconciliation on the runner and no $ASMH_REVIEWER_REGISTER (or a missing or malformed
    file): the resume is refused before anything is loaded or written, so nothing the record states takes effect;
    without the record the lost process is charged its whole allowance and an environment change stays refused. The
    trial itself and its source review refuse to start without it."""
    import tests.dev.kvm_real_model_trial as K
    from asmh.core.api import SqliteStateStore
    monkeypatch.delenv("ASMH_RESUME_RECONCILIATION", raising=False)
    owner_entry, owner = _ssh_key(tmp_path, "the-owner")
    d = tmp_path / "s"
    rec = lost_trial(d)
    SqliteStateStore(d / "trial.db").close()
    signed = _signed_by(rec, owner)
    (d / "reconciliation.json").write_text(json.dumps(signed))
    before = (d / TR.IDENTITY_FILE).read_bytes()
    malformed = tmp_path / "not-a-register.json"
    malformed.write_text(json.dumps({"format": "something-else", "entries": []}))
    for value in (None, "", str(tmp_path / "missing.json"), str(malformed)):
        if value is None:
            monkeypatch.delenv(TR.REVIEWER_REGISTER_ENV, raising=False)
        else:
            monkeypatch.setenv(TR.REVIEWER_REGISTER_ENV, value)
        with pytest.raises(TR.TrialStateError, match="reviewer register"):
            K._open_generation(d, ledger_run=next_id(d), budget=5.0, environment=lambda variant: env(),
                               process={"github_run": "3"})
        assert (d / TR.IDENTITY_FILE).read_bytes() == before and TR.read_record(d)["status"] == TR.RUNNING
        with pytest.raises(TR.TrialStateError, match="reviewer register"):
            K._source_review({})
        with pytest.raises(TR.TrialStateError, match="reviewer register"):
            K._governance_register()
    # the trial library alone refuses an unverifiable record too
    refused(d, "no reviewer register", reconciliation=signed, trust=None)
    # an environment change stays refused without a verifiable record
    refused(d, "different environment", env=env(model_id="claude-sonnet-5-5"))
    # without the record: the whole allowance
    (d / "reconciliation.json").unlink()
    r = resume(d, trust=None)
    assert r.recovery == TR.ABRUPT_PROCESS_LOSS and r.unaccounted_usd == 3.0 and r.charged_usd == 4.0
