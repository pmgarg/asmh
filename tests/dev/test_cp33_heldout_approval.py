"""FR-VR-19, CR-0073: the owner's signed approval of a held-out suite, and the signed aggregate result measured on it.

The suite is a SYNTHETIC fixture; the real held-out suite never reaches builders. Every refusal the independent reviewer asked for
is caused here one at a time: missing, expired, revoked, incorrectly signed, altered and version-mismatched approvals."""
from __future__ import annotations

import copy
import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.core.api import AsmhError, PolicyDenied, ValidationError
from asmh.evals import heldout_approval as H
from asmh.evals.reviewers import ReviewerRegister, ReviewerTrust, load_credential, provision
from asmh.verify import qualification as Q
from asmh.verify.validation import SuiteCandidate, VerifierValidation
from tests.dev.test_verifier_qualification import write_suite

NOW = datetime(2026, 12, 27, 6, 0, tzinfo=timezone.utc)
SECRET = "calc/__init__.py"


class Executor:
    def __init__(self, isolation="MICROVM", image="sha256:" + "1" * 64):
        self._id = {"isolation": isolation, "image": image}

    def identity(self):
        return dict(self._id)


def yes(summary):
    return summary.rsplit("Type exactly: ", 1)[1].strip()


def key(tmp, name, role):
    f = tmp / f"{name}-{role}.cred"
    return provision(f, name, role), load_credential(f)


def raw_result(root, executor, outcome=lambda c, level: "FAIL" if c["kind"] == "SEEDED" and level == c["level"] else "PASS"):
    m = Q.load_manifest(root)

    def run(c):
        return lambda: SimpleNamespace(results=[SimpleNamespace(level=lv, outcome=outcome(c, lv)) for lv in (1, 2, 3, 4, 5)])
    rep, detail = VerifierValidation(Q.QUALIFICATION_PROJECT, lambda: "2026-12-27T00:00:00Z").validate(
        Q.verifier_version(executor), [SuiteCandidate(c["id"], c["kind"], c["method"], c["level"], run(c)) for c in m["candidates"]])
    return {"format": Q.RESULT_FORMAT, "report": rep, "verifier_version": Q.verifier_version(executor), "isolation": "MICROVM",
            "executor": executor.identity(), "suite": {"id": m["id"], "kind": m["kind"], "digest": Q.suite_digest(root)},
            "detail": {str(k): v for k, v in detail.items()}}


@pytest.fixture
def w(tmp_path):
    root = write_suite(tmp_path / "suite", kind="HELD_OUT")
    entry, owner = key(tmp_path, "the-owner", "OWNER_APPROVER")
    other_entry, other = key(tmp_path, "someone", "INDEPENDENT_VERIFIER")
    trust = ReviewerTrust(ReviewerRegister([entry, other_entry]), [owner, other])
    ex = Executor()
    request = H.approval_request(Q.approval_packet(root), ex)
    approval = H.sign_approval(owner, request, days=30, reason="42 candidates", ref="CR-0073", confirm=yes, now=NOW)
    raw = raw_result(root, ex)
    result = H.sign_result(owner, H.aggregate(raw), approval, confirm=yes, now=NOW + timedelta(hours=2))
    return SimpleNamespace(root=root, owner=owner, other=other, entry=entry, trust=trust, ex=ex, request=request, approval=approval,
                           raw=raw, result=result, doc=lambda *a, rev=(): {"format": H.APPROVALS_FORMAT, "approvals": list(a),
                                                                          "revocations": list(rev)})


def status(w, result=None, doc=None, ex=None, trust="own", now=NOW + timedelta(hours=3)):
    return H.qualification_status(w.result if result is None else result, w.doc(w.approval) if doc is None else doc, ex or w.ex,
                                  w.trust if trust == "own" else trust, now=now)


def test_the_approved_suite_run_on_the_approved_verifier_qualifies(w):
    assert w.raw["report"]["status"] == "VALID" and status(w) == []


def test_a_missing_or_expired_approval_is_refused(w):
    assert "no such approval on the governance ref" in status(w, doc=w.doc())
    assert any("not in force now" in p for p in status(w, now=NOW + timedelta(days=30)))
    assert any("not in force now" in p for p in status(w, now=NOW - timedelta(seconds=1)))
    assert status(w, now=NOW + timedelta(days=30, seconds=-1)) == []


def test_a_revoked_approval_and_an_unreadable_revocation_are_refused(w, tmp_path):
    r = H.sign_revocation(w.owner, w.approval, reason="suite replaced", ref="CR-0073", confirm=yes, now=NOW + timedelta(hours=1))
    assert "the owner revoked the approval" in status(w, doc=w.doc(w.approval, rev=[r]))
    r["body"]["approval"] = "sha256:" + "0" * 64
    assert any("revocation on the governance ref cannot be verified" in p for p in status(w, doc=w.doc(w.approval, rev=[r])))
    second = H.sign_approval(w.owner, w.request, days=10, reason="another", ref="CR-0073", confirm=yes, now=NOW)
    r2 = H.sign_revocation(w.owner, second, reason="not needed", ref="CR-0073", confirm=yes, now=NOW)
    assert status(w, doc=w.doc(w.approval, second, rev=[r2])) == []                    # it revokes exactly one approval


def test_an_incorrectly_signed_approval_is_refused(w):
    with pytest.raises(PolicyDenied, match="OWNER_APPROVER"):
        H.sign_approval(w.other, w.request, days=30, reason="r", ref="x", confirm=yes, now=NOW)
    with pytest.raises(ValidationError, match="did not confirm"):
        H.sign_approval(w.owner, w.request, days=30, reason="r", ref="x", confirm=lambda s: "yes", now=NOW)
    forged = {**w.approval, "signature": w.other.sign(w.approval["body"])}
    assert any("signature refused" in p for p in status(w, doc=w.doc(forged)))
    assert any("no signature can be verified" in p for p in status(w, trust=None))
    revoked = ReviewerTrust(ReviewerRegister([w.entry]).revoke(w.entry["key_id"], "lost"), [w.owner])
    assert any("is revoked" in p for p in status(w, trust=revoked))


@pytest.mark.parametrize("change", [
    {"expires_at": "2027-06-01T00:00:00Z"}, {"verifier_version": "asmh-verifier@sha256:" + "0" * 64}, {"reason": "another"},
    {"required_isolation": "CONTAINER_NOT_MICROVM"}, {"note": "an extra field"}])
def test_an_altered_approval_is_refused(w, change):
    a = copy.deepcopy(w.approval)
    a["body"].update(change)
    assert status(w, doc=w.doc(a))
    assert H.record_problems(a, H.APPROVAL_FORMAT, w.trust)
    # even with a result that names the altered body
    r = copy.deepcopy(w.result)
    r["body"]["approval"] = H.digest_of(a["body"])
    assert H.record_problems(r, H.RESULT_FORMAT, w.trust) and status(w, result=r, doc=w.doc(a))
    assert any("not the fields" in p or "did not confirm" in p for p in H.approval_problems(
        w.doc(a), H.digest_of(a["body"]), w.approval["body"]["verifier_version"], w.trust, now=NOW))


def test_another_verifier_version_executor_or_isolation_is_refused(w, monkeypatch):
    assert any("another verifier version" in p for p in status(w, ex=Executor(image="sha256:" + "2" * 64)))
    assert any("another verifier version" in p for p in status(w, ex=Executor("CONTAINER_NOT_MICROVM")))
    monkeypatch.setattr(Q, "verifier_version", lambda ex: "asmh-verifier@sha256:" + "3" * 64)      # one source file changed
    import asmh.verify.api as api
    monkeypatch.setattr(api, "verifier_version", Q.verifier_version)
    assert any("another verifier version" in p for p in status(w))
    with pytest.raises(ValidationError, match="must run in a MICROVM"):
        H.sign_approval(w.owner, {**w.request, "executor": {"isolation": "CONTAINER_NOT_MICROVM"}}, days=1, reason="r", ref="x",
                        confirm=yes)


def test_a_result_of_another_suite_or_an_invalid_or_incomplete_run_never_qualifies(w, tmp_path):
    other = write_suite(tmp_path / "other", kind="HELD_OUT")
    (other / "protected" / "test_0.py").write_text("# another test\n")
    with pytest.raises(ValidationError, match="not measured on the suite"):
        H.sign_result(w.owner, H.aggregate(raw_result(other, w.ex)), w.approval, confirm=yes)
    for outcome, said in ((lambda c, lv: "PASS", "not VALID"), (lambda c, lv: "ERROR", "did not complete on")):
        shared = H.aggregate(raw_result(w.root, w.ex, outcome))
        signed = H.sign_result(w.owner, shared, w.approval, confirm=yes)            # a bad result is evidence too
        assert any(said in p for p in status(w, result=signed)), said
    shared = H.aggregate(w.raw)
    shared["report"]["suite"]["known_good_candidates"] -= 1
    assert "the run did not cover every candidate of the approved suite" in status(
        w, result=H.sign_result(w.owner, shared, w.approval, confirm=yes))
    unsigned = {"body": w.result["body"], "confirmation": w.result["confirmation"], "signature": None}
    assert any("signature refused" in p for p in status(w, result=unsigned)) and status(w, result=w.raw)


def test_no_candidate_test_or_single_verdict_reaches_a_signed_record(w):
    m = Q.load_manifest(w.root)
    texts = [c["id"] for c in m["candidates"]] + [t["file"] for t in m["protected_tests"]] + m["plan"]["criteria"] + [SECRET]
    assert any(t in json.dumps(w.raw) for t in texts)                                # the raw result does name them
    for record in (w.request, w.approval, H.aggregate(w.raw), w.result):
        assert [t for t in texts if t in json.dumps(record)] == []
    packet = Q.approval_packet(w.root)
    assert H.suite_identity({**packet, "candidates": m["candidates"]}) == H.suite_identity(packet)      # an unknown field is dropped
    for bad in ({"seeded_by_level": {"1": {"good-0 fails at calc": 1}}}, {"known_good": "good-0"}, {"kind": "PUBLIC_DEV"},
                {"problems": ["x"]}, {"id": "a sentence about a test"}):
        with pytest.raises(ValidationError):
            H.suite_identity({**packet, **bad})
    raw = copy.deepcopy(w.raw)
    raw["report"]["notes"] = "good-0"
    with pytest.raises(AsmhError, match="does not conform"):
        H.aggregate(raw)


def test_only_a_well_formed_governance_file_is_read(tmp_path, w):
    f = tmp_path / "a.json"
    for text in (None, "{", "[]", json.dumps({"format": H.APPROVALS_FORMAT, "approvals": []}),
                 json.dumps({**w.doc(w.approval), "format": "other"})):
        if text is not None:
            f.write_text(text)
        with pytest.raises(ValidationError):
            H.load_approvals(f)
    f.write_text(json.dumps(w.doc(w.approval)))
    assert status(w, doc=H.load_approvals(f)) == []


def test_the_owner_commands_sign_what_the_runner_wrote(w, tmp_path, capsys):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
    import reviewer_cli
    p = lambda n: str(tmp_path / n)  # noqa: E731
    cred = ["--credential-file", p("the-owner-OWNER_APPROVER.cred")]
    Path(p("request.json")).write_text(json.dumps(w.request))
    Path(p("raw.json")).write_text(json.dumps(w.raw))
    assert reviewer_cli.main(["heldout-approve", "--request", p("request.json"), "--days", "30", "--reason", "final suite", "--ref",
                              "CR-0073", "--out", p("approval.json"), *cred], confirm=yes) == 0
    assert H._main(["aggregate", "--raw", p("raw.json"), "--out", p("aggregate.json")]) == 0
    assert H._main(["aggregate", "--raw", p("raw.json"), "--out", p("aggregate.json")]) == 1        # never overwrites
    assert reviewer_cli.main(["heldout-result", "--aggregate", p("aggregate.json"), "--approval", p("approval.json"), "--out",
                              p("result.json"), *cred], confirm=yes) == 0
    approval, result = (json.loads(Path(p(n)).read_text()) for n in ("approval.json", "result.json"))
    now = datetime.now(timezone.utc) + timedelta(seconds=1)
    assert status(w, result=result, doc=w.doc(approval), now=now) == []
    assert reviewer_cli.main(["heldout-revoke", "--approval", p("approval.json"), "--reason", "replaced", "--ref", "CR-0073", "--out",
                              p("revocation.json"), *cred], confirm=yes) == 0
    rev = json.loads(Path(p("revocation.json")).read_text())
    assert "the owner revoked the approval" in status(w, result=result, doc=w.doc(approval, rev=[rev]), now=now)


def test_the_result_must_be_signed_while_its_approval_is_valid(w):
    """EV2-08: a result signed before its approval began, or after it ended, was not measured under it."""
    late = H.sign_result(w.owner, H.aggregate(w.raw), w.approval, confirm=yes, now=NOW + timedelta(days=30))
    early = H.sign_result(w.owner, H.aggregate(w.raw), w.approval, confirm=yes, now=NOW - timedelta(seconds=1))
    for r in (late, early):
        assert any("outside the validity of its approval" in p for p in status(w, result=r))
    assert any("dated in the future" in p for p in status(w, now=NOW + timedelta(hours=1)))


def test_a_protected_trial_states_whether_its_verifier_is_qualified(w, tmp_path, monkeypatch):
    """EV2-08: the gate had no caller. Absent, empty, older, altered and good, as a protected run asks it."""
    from tests.dev import acceptance_run as A
    monkeypatch.setenv("ASMH_ACCEPTANCE_DIR", str(tmp_path / "private"))
    (tmp_path / "private").mkdir()
    f = tmp_path / "private" / A.HELDOUT_RESULT
    real = H.qualification_status
    monkeypatch.setattr(H, "qualification_status", lambda *a, now=None: real(*a, now=NOW + timedelta(hours=3)))
    good = json.dumps(w.doc(w.approval)).encode()
    ask = lambda raw=good, trust=w.trust, ex=w.ex: A.verifier_qualification(ex, approvals=raw, trust=trust)  # noqa: E731
    assert not ask()["in_force"] and "was not run" in ask()["problems"][0]
    f.write_text("")
    assert "unreadable" in ask()["problems"][0]
    f.write_text(json.dumps(w.result))
    assert ask() == {"in_force": True, "problems": []}
    assert not ask(raw=None)["in_force"] and not ask(raw=b"{}")["in_force"]
    assert "no such approval on the governance ref" in ask(raw=json.dumps(w.doc()).encode())["problems"]
    revoked = H.sign_revocation(w.owner, w.approval, reason="r", ref="x", confirm=yes, now=NOW)
    assert "the owner revoked the approval" in ask(raw=json.dumps(w.doc(w.approval, rev=[revoked])).encode())["problems"]
    assert not ask(ex=Executor(image="sha256:" + "2" * 64))["in_force"]
    f.write_text(json.dumps({**w.result, "body": {**w.result["body"], "incomplete_candidates": 1}}))
    assert not ask()["in_force"]
    # no register or no reachable governance ref: a reason in the report, never a pass
    monkeypatch.setattr(A, "protected_file", lambda path: None)
    assert not A.verifier_qualification(w.ex)["in_force"]

    def unreachable(path):
        raise A.AcceptanceRefused("the protected governance ref could not be fetched")
    monkeypatch.setattr(A, "protected_file", unreachable)
    assert A.verifier_qualification(w.ex)["problems"] == ["the protected governance ref could not be fetched"]
    assert A.public_summary({"verifier_qualification": ask()})["verifier_qualification"] == {"in_force": False}


def summary(w, result=None, doc=None, now=NOW + timedelta(hours=3)):
    return H.qualification_summary(w.result if result is None else result, w.doc(w.approval) if doc is None else doc, w.ex, w.trust, harness="c" * 40, now=now)


def test_the_summary_has_what_the_external_reviewer_asked_for(w):
    """Review of 2026-12-28, section 9: every field, from the signed result, and no candidate."""
    got, m = summary(w), Q.load_manifest(w.root)
    kinds = [c["kind"] for c in m["candidates"]]
    assert got["harness_commit"] == "c" * 40 and got["verifier_version"] == Q.verifier_version(w.ex)
    assert got["executor"] == w.ex.identity() and got["suite"]["digest"] == Q.suite_digest(w.root)
    assert got["candidates"] == {"seeded_defect": kinds.count("SEEDED"), "known_good": len(kinds) - kinds.count("SEEDED"), "incomplete": 0}
    assert got["thresholds"] == {"max_false_negative_rate_mandatory_levels": 0.05, "max_false_positive_rate": 0.1}
    assert {r["level"] for r in got["per_level"] if r["mandatory"]} == {1, 2}
    for r in got["per_level"]:
        assert r["false_positive_rate"] == 0 and r["false_negative_rate"] == (0 if r["seeded_defects"] else None), "nothing measured is no rate"
    assert (got["verdict"], got["problems"]) == ("VALID", [])
    assert got["mandatory_false_negative_rate_within_threshold"] is got["false_positive_rate_within_threshold"] is True
    assert not [c["id"] for c in m["candidates"] if c["id"] in json.dumps(got)] and SECRET not in json.dumps(got)


def test_the_summary_of_a_result_that_does_not_qualify_says_so(w):
    missed = raw_result(w.root, w.ex, outcome=lambda c, level: "PASS")
    got = summary(w, H.sign_result(w.owner, H.aggregate(missed), w.approval, confirm=yes, now=NOW + timedelta(hours=2)))
    assert got["verdict"] == "NOT VALID" and got["problems"] and got["mandatory_false_negative_rate_within_threshold"] is False
    assert summary(w, doc=w.doc())["verdict"] == "NOT VALID", "without its approval"
    forged = copy.deepcopy(w.result)
    forged["body"]["incomplete_candidates"] = 1
    with pytest.raises(ValidationError, match="did not sign"):
        summary(w, forged)


def test_the_harness_is_named_by_a_commit_that_its_files_are(tmp_path, monkeypatch):
    git = lambda *a: subprocess.run(["git", "-C", str(tmp_path), "-c", "user.name=t", "-c", "user.email=t@t", *a], check=True, capture_output=True, text=True).stdout  # noqa: E731
    with pytest.raises(ValidationError, match="no readable git checkout"):
        H.harness_commit(tmp_path)
    git("init", "-q")
    (tmp_path / "f").write_text("1")
    git("add", "f")
    git("commit", "-qm", "x")
    want = git("rev-parse", "HEAD").strip()
    monkeypatch.setenv("GIT_TEST_ASSUME_DIFFERENT_OWNER", "1")                   # root's checkout, asked by the controller's user
    assert H.harness_commit(tmp_path) == want
    (tmp_path / "f").write_text("2")
    with pytest.raises(ValidationError, match="differs from its commit"):
        H.harness_commit(tmp_path)


def test_the_status_command_reads_no_trust_anchor_from_the_checkout(w, tmp_path, capsys):
    inside = Path(__file__).resolve()
    args = ["status", "--result", str(tmp_path / "r.json"), "--microvm-artefacts", str(tmp_path), "--microvm-rootfs", str(tmp_path / "r")]
    assert H._main([*args, "--approvals", str(inside), "--register", str(tmp_path / "x")]) == 1
    assert "inside the checkout" in capsys.readouterr().err
    (tmp_path / "a.json").write_text(json.dumps(w.doc()))
    assert H._main([*args, "--approvals", str(tmp_path / "a.json"), "--register", str(inside)]) == 1
