"""Review 05 IR21: phase exit evidence is trusted only when signed by an ACTIVE INDEPENDENT_VERIFIER key, owner-
confirmed, bound to the exact candidate (git commit + tree) and the obligation; builder identities never qualify."""
import os
from datetime import datetime, timedelta, timezone

import pytest

from asmh.core.api import PolicyDenied, ValidationError
from asmh.evals.exit_report import phase_exit_decision
from asmh.evals.reviewers import (REQUIRED_CHECKS, EVALUATION_SERVICE, HELDOUT_TASK_AUTHOR, INDEPENDENT_VERIFIER,
                                  OWNER_APPROVER,
                                  LoadedCredential,
                                  ReviewerRegister, ReviewerTrust, SignedEvidenceResolver, candidate_ref, key_id_of,
                                  prepare_evidence, sign_evidence)

CAND = candidate_ref("a" * 40, "b" * 40)
OBS = [{"kind": "ci_check_run", "name": n, "head_sha": "a" * 40, "conclusion": "success"} for n in REQUIRED_CHECKS]


def cred(identity, role):
    key = os.urandom(32)
    return LoadedCredential(identity, role, key_id_of(key), "HMAC-SHA256", key)


def entry(c, status="ACTIVE"):
    return {"identity": c.identity, "role": c.role, "key_id": c.key_id, "algorithm": c.algorithm, "status": status}


def signed(c, obligation="FR-EV-01", candidate=CAND, outcome="PASS", now=None):
    rec = prepare_evidence(ref=f"ev:{obligation}", obligation_id=obligation, candidate=candidate, outcome=outcome,
                           observations=OBS, verifier=c, rationale="checked the jobs")
    phrase = "SIGN " + __import__("asmh.core.api", fromlist=["record_digest"]).record_digest(
        {k: v for k, v in rec.items() if k not in ("owner_confirmation", "signature")}).split(":", 1)[1][:16]
    now = now or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return sign_evidence(rec, c, lambda summary: phrase, now=now)


def test_signed_record_resolves_trusted_and_tampering_breaks_it():
    v = cred("independent-reviewer", INDEPENDENT_VERIFIER)
    trust = ReviewerTrust(ReviewerRegister([entry(v)]), [v])
    rec = signed(v)
    got = SignedEvidenceResolver(trust, [rec]).resolve("ev:FR-EV-01")
    assert got.trusted and got.candidate_digest == CAND and got.obligation_id == "FR-EV-01"
    bad = {**rec, "outcome": "PASS", "candidate": candidate_ref("c" * 40, "b" * 40)}
    assert not SignedEvidenceResolver(trust, [bad]).resolve("ev:FR-EV-01").trusted
    assert SignedEvidenceResolver(trust, [rec]).resolve("ev:unknown") is None


def test_signing_needs_the_verifier_role_and_the_exact_phrase():
    a = cred("someone", EVALUATION_SERVICE)
    rec = prepare_evidence(ref="ev:x", obligation_id="FR-EV-01", candidate=CAND, outcome="PASS", observations=OBS,
                           verifier=a, rationale="r")
    with pytest.raises(PolicyDenied):
        sign_evidence(rec, a, lambda s: "anything")
    v = cred("independent-reviewer", INDEPENDENT_VERIFIER)
    rec = prepare_evidence(ref="ev:x", obligation_id="FR-EV-01", candidate=CAND, outcome="PASS", observations=OBS,
                           verifier=v, rationale="r")
    with pytest.raises(PolicyDenied):
        sign_evidence(rec, v, lambda s: "SIGN wrong")
    with pytest.raises(ValidationError):
        prepare_evidence(ref="ev:y", obligation_id="X", candidate=CAND, outcome="PASS", observations=[], verifier=v,
                         rationale="r")


def test_revoked_unregistered_or_builder_identities_never_count():
    v = cred("independent-reviewer", INDEPENDENT_VERIFIER)
    rec = signed(v)
    revoked = ReviewerTrust(ReviewerRegister([entry(v, "REVOKED")]), [v])
    assert not SignedEvidenceResolver(revoked, [rec]).resolve("ev:FR-EV-01").trusted
    other = cred("independent-reviewer-2", INDEPENDENT_VERIFIER)
    assert not SignedEvidenceResolver(ReviewerTrust(ReviewerRegister([entry(other)]), [other]),
                                      [rec]).resolve("ev:FR-EV-01").trusted
    with pytest.raises(PolicyDenied):
        ReviewerRegister([entry(cred("claude-builder", INDEPENDENT_VERIFIER))])


def test_verifier_must_be_separate_from_task_author_and_evaluation_service():
    for role in (HELDOUT_TASK_AUTHOR, EVALUATION_SERVICE):
        with pytest.raises(ValidationError):
            ReviewerRegister([entry(cred("same-person", INDEPENDENT_VERIFIER)), entry(cred("same-person", role))])


def test_the_owner_approver_is_not_the_independent_verifier():
    """One name in both roles would confirm its own approvals. A revoked key holds no role."""
    v, o = cred("one-name", INDEPENDENT_VERIFIER), cred("one-name", OWNER_APPROVER)
    with pytest.raises(ValidationError, match="separate signers"):
        ReviewerRegister([entry(v), entry(o)])
    with pytest.raises(ValidationError, match="separate signers"):
        ReviewerRegister([entry(v), entry(cred("One-Name", OWNER_APPROVER))])
    ReviewerRegister([entry(v, "REVOKED"), entry(o)])
    ReviewerRegister([entry(v), entry(cred("another-name", OWNER_APPROVER))])


def _report(ids, verdict="PASS"):
    from asmh.evals.exit_report import template
    r = template(0)
    for sec in ("mandatory_acceptance", "functional_acceptance"):
        r[sec]["verdict"] = verdict
        for it in r[sec]["items"]:
            it["verdict"] = verdict
            it["evidence"] = [f"ev:{it['id']}"]
            ids.append(it["id"])
    return r


def test_exit_decision_with_signed_evidence_for_the_exact_candidate():
    v = cred("independent-reviewer", INDEPENDENT_VERIFIER)
    trust = ReviewerTrust(ReviewerRegister([entry(v)]), [v])
    ids: list[str] = []
    rep = _report(ids)
    recs = [signed(v, obligation=i) for i in ids]
    assert phase_exit_decision(rep, CAND, SignedEvidenceResolver(trust, recs))["status"] == "CRITERIA_MET"
    assert phase_exit_decision(rep, CAND, SignedEvidenceResolver(trust, []))["status"] != "CRITERIA_MET"
    builder = cred("independent-reviewer", INDEPENDENT_VERIFIER)          # same name, key not registered
    forged = [signed(builder, obligation=i) for i in ids]
    assert phase_exit_decision(rep, CAND, SignedEvidenceResolver(trust, forged))["status"] != "CRITERIA_MET"
    other = phase_exit_decision(rep, candidate_ref("d" * 40, "b" * 40), SignedEvidenceResolver(trust, recs))
    assert other["status"] == "CRITERIA_NOT_MET" and any("another candidate" in r for r in other["reasons"])


# ---------------------------------------------------------------- final re-review IR21: confirmation is signed
def _ts(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _setup():
    v = cred("independent-reviewer", INDEPENDENT_VERIFIER)
    return v, ReviewerTrust(ReviewerRegister([entry(v)]), [v])


def test_confirmation_metadata_and_verification_time_are_inside_the_signature():
    v, trust = _setup()
    old = signed(v, now=_ts(datetime.now(timezone.utc) - timedelta(days=60)))
    assert SignedEvidenceResolver(trust, [old]).resolve("ev:FR-EV-01").trusted
    fresh = _ts(datetime.now(timezone.utc))
    oc = old["owner_confirmation"]
    tampered = [
        {**old, "owner_confirmation": {**oc, "confirmed_at": fresh}},           # refresh stale evidence
        {**old, "owner_confirmation": {**oc, "confirmed": False}},
        {**old, "owner_confirmation": {**oc, "phrase": "SIGN 0000000000000000"}},
        {**old, "owner_confirmation": {**oc, "record_body_digest": "sha256:" + "0" * 64}},
        {**old, "owner_confirmation": {**oc, "method": "added later"}},
        {**old, "owner_confirmation": None},
        {k: val for k, val in old.items() if k != "owner_confirmation"},
    ]
    for t in tampered:
        got = SignedEvidenceResolver(trust, [t]).resolve("ev:FR-EV-01")
        assert not got.trusted and got.verified_at.year == 1970, t["owner_confirmation"]


def test_a_confirmation_cannot_be_moved_onto_another_record():
    v, trust = _setup()
    a = signed(v, obligation="FR-EV-01")
    b = signed(v, obligation="FR-EV-02", now=_ts(datetime.now(timezone.utc) - timedelta(days=60)))
    swapped = {**b, "owner_confirmation": a["owner_confirmation"]}
    assert not SignedEvidenceResolver(trust, [swapped]).resolve("ev:FR-EV-02").trusted
    swapped_sig = {**b, "owner_confirmation": a["owner_confirmation"], "signature": a["signature"]}
    assert not SignedEvidenceResolver(trust, [swapped_sig]).resolve("ev:FR-EV-02").trusted


def test_stale_signed_evidence_does_not_meet_the_exit_criteria():
    v, trust = _setup()
    ids: list[str] = []
    rep = _report(ids)
    stale = [signed(v, obligation=i, now=_ts(datetime.now(timezone.utc) - timedelta(days=60))) for i in ids]
    res = SignedEvidenceResolver(trust, stale)
    assert all(res.resolve(f"ev:{i}").trusted for i in ids)               # authentic, only old
    d = phase_exit_decision(rep, CAND, res)
    assert d["status"] == "CRITERIA_NOT_MET" and any("stale" in r for r in d["reasons"])
    refreshed = [{**r, "owner_confirmation": {**r["owner_confirmation"],
                                              "confirmed_at": _ts(datetime.now(timezone.utc))}} for r in stale]
    d = phase_exit_decision(rep, CAND, SignedEvidenceResolver(trust, refreshed))
    assert d["status"] == "CRITERIA_NOT_MET" and any("provenance not verified" in r for r in d["reasons"])


def test_future_or_malformed_verification_time_is_refused():
    v, trust = _setup()
    future = signed(v, now=_ts(datetime.now(timezone.utc) + timedelta(hours=2)))
    assert not SignedEvidenceResolver(trust, [future]).resolve("ev:FR-EV-01").trusted
    rec = prepare_evidence(ref="ev:x", obligation_id="FR-EV-01", candidate=CAND, outcome="PASS", observations=OBS,
                           verifier=v, rationale="r")
    for bad in ("2026-12-12 10:00:00", "2026-12-12T10:00:00+04:00", "yesterday"):
        with pytest.raises(ValidationError):
            sign_evidence(rec, v, lambda s: "unused", now=bad)
    # the resolver's clock is injectable, so the boundary is tested without sleeping
    t0 = datetime.now(timezone.utc)
    ok = signed(v, now=_ts(t0))
    assert SignedEvidenceResolver(trust, [ok], now=t0).resolve("ev:FR-EV-01").trusted
    assert not SignedEvidenceResolver(trust, [ok], now=t0 - timedelta(hours=1)).resolve("ev:FR-EV-01").trusted


def test_signed_records_cannot_be_signed_again_and_old_format_is_not_trusted():
    v, trust = _setup()
    rec = signed(v)
    with pytest.raises(ValidationError):
        sign_evidence({**rec, "signature": None}, v, lambda s: "unused")
    from asmh.core.api import record_digest
    from asmh.evals.admission import _mac
    body = {k: val for k, val in rec.items() if k not in ("owner_confirmation", "signature")}
    v1 = {**rec, "format": "asmh-exit-evidence/1", "signature": _mac(v._key, {**body, "format":
                                                                               "asmh-exit-evidence/1"})}
    assert not SignedEvidenceResolver(trust, [v1]).resolve("ev:FR-EV-01").trusted
    assert record_digest(body)  # body digest is what the owner confirmed


def test_a_validly_signed_confirmation_must_name_this_exact_body():
    """Even a record signed with the real key is untrusted when its confirmation names another body (e.g. a signer
    tool that confirmed one record and signed another)."""
    from asmh.evals.admission import _mac
    v, trust = _setup()
    rec = signed(v)
    for field, value in (("phrase", "SIGN 0000000000000000"), ("record_body_digest", "sha256:" + "0" * 64)):
        bad = {**rec, "owner_confirmation": {**rec["owner_confirmation"], field: value}, "signature": None}
        bad["signature"] = _mac(v._key, {k: val for k, val in bad.items() if k != "signature"})
        assert not SignedEvidenceResolver(trust, [bad]).resolve("ev:FR-EV-01").trusted, field


# ---------------------------------------------------------------- P0EV-06: contradicting and unsupported evidence
def _all_passing(v):
    ids: list[str] = []
    rep = _report(ids)
    return rep, ids, [signed(v, obligation=i) for i in ids]


def _force_signed(v, observations):
    """A PASS over `observations`, signed without this module's checks (an older or altered signing tool)."""
    from asmh.evals import reviewers as R
    rec = {**prepare_evidence(ref="ev:FR-EV-01", obligation_id="FR-EV-01", candidate=CAND, outcome="FAIL",
                              observations=observations, verifier=v, rationale="r"), "outcome": "PASS"}
    body = R._evidence_body(rec)
    rec["owner_confirmation"] = {"confirmed": True, "phrase": R._evidence_phrase(body),
                                 "record_body_digest": R.record_digest(body),
                                 "confirmed_at": _ts(datetime.now(timezone.utc))}
    return {**rec, "signature": v.sign(R._evidence_signed_payload(rec))}


def test_a_trusted_fail_blocks_the_exit_whatever_its_ref_or_the_report_cites():
    v, trust = _setup()
    rep, ids, recs = _all_passing(v)
    fail = {**prepare_evidence(ref="ev:second-look", obligation_id=ids[0], candidate=CAND, outcome="FAIL",
                               observations=OBS, verifier=v, rationale="wrong"), }
    fail = sign_evidence(fail, v, lambda s: s.split("Type exactly: ")[1].strip())
    for order in (recs + [fail], [fail] + recs):
        d = phase_exit_decision(rep, CAND, SignedEvidenceResolver(trust, order))
        assert d["status"] == "CRITERIA_NOT_MET" and any("ev:second-look" in r for r in d["reasons"])
    stranger = {**fail, "signature": "00"}                   # an unsigned FAIL is nobody's verdict
    assert phase_exit_decision(rep, CAND, SignedEvidenceResolver(trust, recs + [stranger]))["status"] == "CRITERIA_MET"


def test_two_records_under_one_ref_are_refused():
    v, trust = _setup()
    a, b = signed(v), signed(v, outcome="FAIL")
    for pair in ([a, b], [b, a]):
        with pytest.raises(ValidationError, match="ev:FR-EV-01"):
            SignedEvidenceResolver(trust, pair)
    assert SignedEvidenceResolver(trust, [a, dict(a)]).resolve("ev:FR-EV-01").trusted      # the same file twice


@pytest.mark.parametrize("obs", [
    [{"kind": "ci_check_run", "name": "python", "head_sha": "a" * 40, "conclusion": "failure"}],
    [{"kind": "ci_check_run", "name": "python", "head_sha": "e" * 40, "conclusion": "success"}],
    [{"kind": "ci_check_run", "name": "python", "head_sha": "a" * 40, "conclusion": "skipped"}],
    OBS + [{"kind": "ci_check_run", "name": "formal", "head_sha": "a" * 40, "conclusion": None}],
    OBS[1:], OBS[:1],                                                                # V-IA-02: a required check is absent
    OBS[1:] + [{**OBS[0], "conclusion": "skipped"}],                                 # ... or only skipped
    OBS + [{"kind": "runner_run", "name": "kvm", "id": "1", "head_sha": "a" * 40, "conclusion": "failure"}],
    [{"job": "x"}]])
def test_a_pass_needs_observations_that_succeeded_at_the_candidate(obs):
    v, trust = _setup()
    with pytest.raises(ValidationError, match="do not support"):
        prepare_evidence(ref="ev:x", obligation_id="FR-EV-01", candidate=CAND, outcome="PASS", observations=obs,
                         verifier=v, rationale="r")
    forced = _force_signed(v, obs)
    with pytest.raises(PolicyDenied, match="nothing signed"):
        sign_evidence({**forced, "owner_confirmation": None, "signature": None}, v, lambda s: "x")
    rep, ids, recs = _all_passing(v)
    recs = [forced if r["ref"] == forced["ref"] else r for r in recs]
    assert phase_exit_decision(rep, CAND, SignedEvidenceResolver(trust, recs))["status"] == "CRITERIA_NOT_MET"


def test_the_signer_sees_every_observation_and_a_skipped_push_job_or_other_commits_runner_run_is_no_problem():
    v, _ = _setup()
    # V-IA-01: the names GitHub really gives the jobs a pull request's push run skips (seen at aee41c93)
    obs = OBS + [{"kind": "ci_check_run", "name": n, "head_sha": "a" * 40, "conclusion": "skipped"}
                 for n in ("github.event_name == 'push' && 'python [push]' || 'python'", "contract-validator-full")] + [
                 {"kind": "runner_run", "name": "kvm", "id": "77", "head_sha": "e" * 40, "conclusion": "success"}]
    rec = prepare_evidence(ref="ev:x", obligation_id="FR-EV-01", candidate=CAND, outcome="PASS", observations=obs,
                           verifier=v, rationale="r")
    seen = []
    sign_evidence(rec, v, lambda s: seen.append(s) or s.split("Type exactly: ")[1].strip())
    assert "python : success at aaaaaaaaaaaa" in seen[0] and "kvm 77: success at eeeeeeeeeeee (ANOTHER COMMIT)" in seen[0]
