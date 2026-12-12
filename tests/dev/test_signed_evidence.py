"""Signed verification evidence from verifier runs and evidence-store-backed rubric citations (S1.9.1 and S1.9.8 wiring
with workstream B; FR-VR-10, FR-VR-11; K3 sections 1 to 4; LLD C13.3 observation channels and canaries).

Real B components: SigningService, EvidenceProducer, EvidenceVerifier, EvidenceStore (synthetic keys). The verifier run
in the grader test is the real VerifierService on the isolated Docker executor."""
from __future__ import annotations

import sqlite3
import sys
from pathlib import Path

import pytest

from asmh.core.api import ValidationError, new_id, record_digest
from asmh.security.api import SignerKeyRegister, SigningService
from asmh.thread.api import CurrentVersions, EvidenceProducer, EvidenceStore, EvidenceVerifier, evidence_status
from asmh.verify import service as SVC
from asmh.verify.api import EvidencePublisher, StoreHeldEvidence
from asmh.verify.rubrics import EvidenceFact, HeldEvidence
from asmh.verify.service import CheckResult, ExecResult, FrozenCandidate, VerificationRun
from tests.dev import test_verify_service as TVS
from tests.dev.test_evidence import APPROVER, TRUST
from tests.dev.test_verify_service import needs_grader

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_rubrics as TR  # noqa: E402

PRJ = "prj_01J00000000000000000000000"
POLICY = {"version": "1.0.0-phase1.1", "digest": "sha256:" + "5" * 64}
SUITE = {"suite_id": "protected", "digest": "sha256:" + "3" * 64}
COMMIT = "c" * 40
SHOT = ("screenshot:flow-1", "sha256:" + "2" * 64)     # a controller-held capture, not an evidence-store record


@pytest.fixture(scope="module")
def signing(identity_keys):
    signer = SigningService({k: v for k, v in identity_keys.items() if k != "run-identity"}, trust_policy=TRUST)
    return EvidenceProducer(signer), EvidenceVerifier(TRUST, SignerKeyRegister.from_records(signer.public_keys()),
                                                      security_approvers=[APPROVER])


@pytest.fixture
def pub(signing, tmp_path):
    producer, verifier = signing
    store = EvidenceStore(tmp_path / "ev.db", verifier, project_id=PRJ)
    yield EvidencePublisher(producer, store, PRJ, lambda: "2026-12-12T12:00:00.000Z", POLICY, "0.1.0")
    store.close()


def synthetic_run(results, gaps=()):
    fc = FrozenCandidate(COMMIT, "d" * 40, Path("/nonexistent"), {"calc/__init__.py": "sha256:" + "1" * 64})
    return VerificationRun(fc, (1, 2), None, tuple(results), tuple(gaps), {"image": "asmh-eval-runner:dev"}, "PASS")


def current_for(run, req_versions):
    return CurrentVersions(requirements=dict(req_versions), source_commit=run.candidate.commit,
                           artifact_digests=frozenset([run.candidate.digest]), suites={SUITE["suite_id"]: SUITE["digest"]},
                           environment_digest=record_digest(dict(run.executor)), policy_bundle_digest=POLICY["digest"])


# ------------------------------------------------------------------ canaries (LLD C13.3, pure)
def junit(*cases):
    """A report the way the trusted runner writes it: the protected file is test_p.py, canaries test_zcanary_<nonce>.py;
    pytest's exit code follows the outcomes (1 when anything failed)."""
    def cls(n):
        return f"test_zcanary_{n.rsplit('_', 1)[1]}" if n.startswith("test_canary_") else "test_p"
    body = "".join(f'<testcase classname="{cls(n)}" name="{n}">{"<failure/>" if o == "FAIL" else ""}</testcase>'
                   for n, o in cases)
    return ExecResult(1 if any(o == "FAIL" for _n, o in cases) else 0, False, f"<testsuite>{body}</testsuite>", "")


EXPECTED_A = frozenset({("test_p", "test_a")})


def test_canaries_decide_whether_an_in_process_pass_counts():
    n = "0123456789abcdef"
    E = EXPECTED_A
    can = [(f"test_canary_pass_{n}", "PASS"), (f"test_canary_fail_{n}", "FAIL")]
    assert SVC._canary_outcome(junit(("test_a", "PASS"), *can), 1, n, E)[0] == "PASS"
    forged = SVC._canary_outcome(junit(("test_a", "PASS")), 1, n, E)            # a report without the planted canaries
    assert forged[:2] == ("UNVERIFIABLE", "CANARY_MISMATCH")
    inverted = [(f"test_canary_pass_{n}", "PASS"), (f"test_canary_fail_{n}", "PASS")]   # everything forced to pass
    assert SVC._canary_outcome(junit(("test_a", "PASS"), *inverted), 1, n, E)[:2] == ("UNVERIFIABLE", "CANARY_MISMATCH")
    other = [(f"test_canary_pass_{'f' * 16}", "PASS"), (f"test_canary_fail_{'f' * 16}", "PASS")]  # replayed report
    assert SVC._canary_outcome(junit(("test_a", "PASS"), *other), 1, n, E)[0] == "UNVERIFIABLE"
    assert SVC._canary_outcome(junit(("test_a", "FAIL")), 1, n, E)[0] == "FAIL"   # a failure is never hidden
    assert SVC._canary_outcome(junit(*can), 1, n, E)[:2] == ("UNVERIFIABLE", "RESULT_MISMATCH")   # test_a not reported
    assert SVC._canary_outcome(junit(("test_a", "PASS"), *can), 1, n)[:2] == ("UNVERIFIABLE", "RESULT_MISMATCH")  # no ids
    extra = junit(("test_a", "PASS"), ("test_b", "PASS"), *can)                 # a case the protected file never declared
    assert SVC._canary_outcome(extra, 1, n, E)[:2] == ("UNVERIFIABLE", "RESULT_MISMATCH")
    ok = junit(("test_a", "PASS"), *can)
    assert SVC._canary_outcome(ExecResult(0, False, ok.junit, ""), 1, n, E)[:2] == ("UNVERIFIABLE", "RESULT_MISMATCH")
    assert b"assert sum([1, 1]) == 3" in SVC.canary_source(n)


# ------------------------------------------------------------------ publishing (pure run data, real B store)
def test_publish_signs_one_record_per_obligation_with_the_profile_channel(pub):
    req = "req_01J00000000000000000000001"
    run = synthetic_run([
        CheckResult(2, "t1", "PASS", None, "2 passed", "TO-ADD", f"{req}.AC1", "candidate_in_process"),
        CheckResult(2, "t2", "PASS", None, "1 passed", "TO-BB", f"{req}.AC2", "candidate_blackbox"),
        CheckResult(2, "t3", "FAIL", "TEST_FAILED", "x failed", "TO-BB", f"{req}.AC2", "candidate_blackbox"),
        CheckResult(2, "t4", "FAIL", "BUILD_ERROR", "candidate did not build", "TO-NB", f"{req}.AC3"),
        CheckResult(1, "tests/test_calc.py", "PASS", None, "1 passed")], gaps=("unsupported claim: fast",))
    ids = pub.publish(run, requirement_versions={req: 3}, suite=SUITE)
    assert sorted(ids) == ["TO-ADD", "TO-BB", "TO-NB"]
    recs = {ob: pub.store.get(i) for ob, i in ids.items()}
    assert recs["TO-ADD"]["observation"] == {"channel": "CANDIDATE_REPORTED", "integrity": "CANARY_AND_COUNT"}
    assert recs["TO-ADD"]["execution_profile"] == "candidate_in_process" and recs["TO-ADD"]["result"]["outcome"] == "PASS"
    assert recs["TO-BB"]["observation"]["channel"] == "CONTROLLER_OBSERVED" and recs["TO-BB"]["result"]["outcome"] == "FAIL"
    assert recs["TO-NB"]["execution_profile"] == "static"
    assert recs["TO-ADD"]["subject"]["requirement"] == {"id": req, "version": 3, "criterion_id": f"{req}.AC1"}
    assert recs["TO-ADD"]["result"]["gaps"] == ["unsupported claim: fast"]
    cur = current_for(run, {req: 3})
    assert all(evidence_status(r, cur, pub.store.revoked_ids()) == "CURRENT" for r in recs.values())
    obs = run.observations(ids)
    assert {o["obligation_id"]: o["outcome"] for o in obs} == {"TO-ADD": "PASS", "TO-BB": "FAIL", "TO-NB": "FAIL"}
    # a newer requirement version makes the same record STALE (derived, never stored)
    assert evidence_status(recs["TO-ADD"], current_for(run, {req: 4}), ()) == "STALE"


def test_publish_fails_closed_without_a_current_requirement_version_or_criterion(pub):
    req = "req_01J00000000000000000000001"
    run = synthetic_run([CheckResult(2, "t1", "PASS", None, "", "TO-ADD", f"{req}.AC1", "candidate_in_process")])
    with pytest.raises(ValidationError):
        pub.publish(run, requirement_versions={}, suite=SUITE)
    bad = synthetic_run([CheckResult(2, "t1", "PASS", None, "", "TO-ADD", "AC1", "candidate_in_process")])
    with pytest.raises(ValidationError):
        pub.publish(bad, requirement_versions={req: 1}, suite=SUITE)


@needs_grader
def test_real_verifier_run_publishes_signed_evidence_the_store_accepts(pub, tmp_path):
    run = TVS.run(tmp_path)
    assert run.outcome == "PASS"
    ids = pub.publish(run, requirement_versions={TVS.REQ: 1}, suite=SUITE)
    assert sorted(ids) == ["TO-ADD", "TO-MUL"]
    for i in ids.values():
        rec = pub.store.get(i)
        assert rec["result"]["outcome"] == "PASS" and rec["subject"]["source_commit"] == run.candidate.commit
        assert rec["observation"] == {"channel": "CANDIDATE_REPORTED", "integrity": "CANARY_AND_COUNT"}


# ------------------------------------------------------------------ rubric citations through the store (rule 1)
def held_store(pub, outcome="PASS", candidate=COMMIT):
    req = TR.REQ
    run = synthetic_run([CheckResult(2, "t1", outcome, None, "", "TO-1", TR.CRIT, "candidate_blackbox")])
    ids = pub.publish(run, requirement_versions={req: 1}, suite=SUITE)
    rec = pub.store.get(ids["TO-1"])
    extra = HeldEvidence()
    extra.add(EvidenceFact(SHOT[0], "OBSERVED", SHOT[1], True, True, "PASS", "tsk_v", candidate, (), etype="SCREENSHOT"))
    he = StoreHeldEvidence(pub.store, lambda: current_for(run, {req: 1}), evidence_status,
                           subjects=[{"scope": "CRITERION", "subject": {"requirement": {"id": req, "version": 1,
                                                                                         "criterion_id": TR.CRIT}}}],
                           held=extra)
    return he, (rec["id"], StoreHeldEvidence.digest_of(rec)), rec


def rubric_items(e_test):
    return [TR.item("RB-SAFE", 8, [TR.ev("TEST_RESULT", e_test)]), TR.item("RB-UX", 8, [TR.ev("SCREENSHOT", SHOT)]),
            TR.item("RB-DOC", 2, [TR.ev("CODE_REF", TR.E_CODE)])]


def test_rubric_cites_signed_store_evidence(pub):
    he, e_test, _ = held_store(pub)
    S = TR.scorer(evidence=he)
    rec = TR.submit(S, rubric_items(e_test), j=TR.job(candidate=COMMIT))
    assert rec.status == "DERIVED" and rec.record["verdict"] == "PASS"


def test_revoked_or_unknown_or_tampered_store_evidence_is_not_citable(pub):
    he, e_test, rec = held_store(pub)
    S = TR.scorer(evidence=he)
    wrong = (e_test[0], "sha256:" + "0" * 64)
    assert TR.submit(S, rubric_items(wrong), j=TR.job(candidate=COMMIT)).record["verdict"] != "PASS"
    unknown = (new_id("evd"), e_test[1])
    assert TR.submit(S, rubric_items(unknown), j=TR.job(candidate=COMMIT)).record["verdict"] != "PASS"
    pub.store.append_revocation(pub.producer.revoke(rec["id"], "VERIFIER_DEFECT",
                                                    {"id": "asmh-verification-controller", "kind": "service"}))
    assert he.lookup(rec["id"]).current is False
    assert TR.submit(S, rubric_items(e_test), j=TR.job(candidate=COMMIT)).record["verdict"] != "PASS"


def test_tampered_row_is_never_served_as_citable_evidence(pub, tmp_path):
    he, e_test, rec = held_store(pub)
    con = sqlite3.connect(tmp_path / "ev.db")
    try:
        names = [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='trigger'")]
        for n in names:
            con.execute(f"DROP TRIGGER {n}")
        env = con.execute("SELECT envelope FROM evidence WHERE record_id = ?", (rec["id"],)).fetchone()[0]
        con.execute("UPDATE evidence SET envelope = ? WHERE record_id = ?",
                    (env.replace('"payload":"', '"payload":"A', 1), rec["id"]))
        con.commit()
    finally:
        con.close()
    assert he.lookup(rec["id"]) is None


def test_store_failing_evidence_fails_a_passing_mandatory_score(pub):
    he, e_test, _ = held_store(pub, outcome="FAIL")
    S = TR.scorer(evidence=he)
    r = TR.submit(S, rubric_items(e_test), j=TR.job(candidate=COMMIT))
    assert r.record["verdict"] != "PASS"


# ------------------------------------------------------------------ review A08: obligation guards resolve evidence
def test_observations_count_only_when_they_resolve_in_the_signed_store(pub):
    from asmh.verify.api import resolved_observations, verification_outcome
    req = "req_01J00000000000000000000001"
    run = synthetic_run([CheckResult(2, "t1", "PASS", None, "", "TO-ADD", f"{req}.AC1", "candidate_in_process"),
                         CheckResult(2, "t2", "PASS", None, "", "TO-BB", f"{req}.AC2", "candidate_blackbox")])
    ids = pub.publish(run, requirement_versions={req: 1}, suite=SUITE)
    cur, cand = current_for(run, {req: 1}), run.candidate.commit
    exp = [{"id": o, "kind": "CRITERION", "ref": f"{req}.AC1", "mandatory": True,
            "requires_controller_observation": False} for o in ("TO-ADD", "TO-BB")]
    obs = run.observations(ids)

    def outcome(observed, current=cur, store=pub.store):
        r = resolved_observations(observed, store, current, candidate=cand, evidence_status=evidence_status)
        return verification_outcome(exp, r, "IMPLEMENTATION", {"source_commit": cand}), r
    assert outcome(obs)[0].outcome == "PASS"
    forged = [dict(o, evidence_id="evd_01J00000000000000000000099") if o["obligation_id"] == "TO-ADD" else o
              for o in obs]                                                  # the marker names unsigned evidence
    v, r = outcome(forged)
    assert v.outcome != "PASS" and "not signed evidence" in r[[o["obligation_id"] for o in r].index("TO-ADD")]["resolution"]
    lied = [dict(o, channel="CONTROLLER_OBSERVED") for o in obs]           # in-process result relabelled
    assert outcome(lied)[0].outcome != "PASS"
    assert outcome(obs, current=current_for(run, {req: 2}))[0].outcome != "PASS"          # STALE now
    assert outcome(obs, store=None)[0].outcome != "PASS"                                  # no store: fail closed
    pub.store.append_revocation(pub.producer.revoke(ids["TO-BB"], "VERIFIER_DEFECT",
                                                    {"id": "asmh-verification-controller", "kind": "service"}))
    v, r = outcome(obs)
    assert v.outcome != "PASS" and [o["resolution"] for o in r if o["obligation_id"] == "TO-BB"] == ["REVOKED"]
