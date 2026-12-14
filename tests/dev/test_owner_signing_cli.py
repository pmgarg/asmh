"""Checkpoint 12 review E07/E04: the owner signs a protocol approval and an audit-disagreement resolution with an
OWNER_APPROVER SSH-Ed25519 key through tools/reviewer_cli.py, and the trial code accepts exactly those records.
SYNTHETIC keys made here in temporary directories with ssh-keygen; the builder never holds the owner's key."""
import json
import shutil
import sys
from pathlib import Path

import pytest

from asmh.core.api import PolicyDenied
from asmh.evals.api import load_protocol, protocol_digest
from asmh.evals.operator import OperatorDecision, audit_clearance, audit_disagreements, audit_sample
from asmh.evals.protocol import run_authorised, verify_protocol_review
from asmh.evals.reviewers import (EVALUATION_SERVICE, OWNER_APPROVER, ReviewerRegister, ReviewerTrust,
                                  _provision_ssh)

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import reviewer_cli  # noqa: E402

pytestmark = pytest.mark.skipif(shutil.which("ssh-keygen") is None, reason="OpenSSH ssh-keygen not installed")


@pytest.fixture
def env(tmp_path):
    owner = _provision_ssh(tmp_path / "owner.cred", "prateek-owner", OWNER_APPROVER, now="t0", passphrase="")
    svc = _provision_ssh(tmp_path / "svc.cred", "asmh-evaluation-runner", EVALUATION_SERVICE, now="t0", passphrase="")
    return {"tmp": tmp_path, "trust": ReviewerTrust(ReviewerRegister([owner, svc]))}


def typed(phrase_ok=True):
    def confirm(summary):
        phrase = summary.rsplit("Type exactly: ", 1)[1].strip()
        return phrase if phrase_ok else phrase + "x"
    return confirm


def test_the_owner_signs_the_protocol_approval_and_only_that_record_authorises(env):
    out = env["tmp"] / "review.json"
    rc = reviewer_cli.main(["protocol-review", "--credential-file", str(env["tmp"] / "owner.cred"),
                            "--decision", "APPROVED", "--decision-ref", "owner card", "--out", str(out)],
                           confirm=typed())
    assert rc == 0
    rec = json.loads(out.read_text())
    review = verify_protocol_review(rec, env["trust"])
    assert review.verified and review.protocol_digest == protocol_digest(load_protocol())
    assert review.reviewer == "prateek-owner" and review.decision == "APPROVED"
    with pytest.raises(PolicyDenied, match="runtime qualification|QA"):        # still needs the slice's evidence
        run_authorised(load_protocol(), review, "SLICE-1")
    rec["body"]["protocol_digest"] = "sha256:" + "0" * 64                      # altered after signing
    with pytest.raises(PolicyDenied):
        verify_protocol_review(rec, env["trust"])


def test_nothing_is_signed_without_the_typed_phrase_or_with_another_role(env):
    out = env["tmp"] / "r.json"
    assert reviewer_cli.main(["protocol-review", "--credential-file", str(env["tmp"] / "owner.cred"),
                              "--decision", "APPROVED", "--decision-ref", "x", "--out", str(out)],
                             confirm=typed(False)) == 2 and not out.exists()
    assert reviewer_cli.main(["protocol-review", "--credential-file", str(env["tmp"] / "svc.cred"),
                              "--decision", "APPROVED", "--decision-ref", "x", "--out", str(out)],
                             confirm=typed()) == 2 and not out.exists()


def _population(n):
    return [{**OperatorDecision(f"apr_{i}", "SPEC", "GRANT", {}, "sha256:x").as_dict(), "project_id": "prj_t1"}
            for i in range(n)]


TRIALS = {"t1": {"project_id": "prj_t1", "evidence": "sha256:" + "1" * 64},
          "t2": {"project_id": "prj_t2", "evidence": "sha256:" + "2" * 64}}


def test_the_owner_signs_an_audit_resolution_that_clears_exactly_its_disagreement(env):
    """M06: the CLI takes the disagreement from the owner's signed audit completion (decision, version, trials, note)
    and binds the evidence digest of every affected trial; the clearance accepts exactly that record."""
    b = audit_sample(_population(3), batch_id="batch-1")
    comp = owner_completion(env, b, {"apr_2": {"verdict": "DISAGREE", "material": True, "trials": ["t1", "t2"]}})
    cpath, epath, out = env["tmp"] / "completion.json", env["tmp"] / "evidence.json", env["tmp"] / "res.json"
    cpath.write_text(json.dumps(comp))
    epath.write_text(json.dumps({t: v["evidence"] for t, v in TRIALS.items()}))
    assert reviewer_cli.main(["audit-resolution", "--credential-file", str(env["tmp"] / "owner.cred"),
                              "--completion", str(cpath), "--decision", "apr_2", "--evidence", str(epath),
                              "--outcome", "OPERATOR_OVERRULED", "--revalidated", "t1", "--out", str(out)],
                             confirm=typed()) == 0
    rec = json.loads(out.read_text())
    (dis,) = audit_disagreements(comp["body"])
    pd = protocol_digest(load_protocol())
    assert audit_clearance(b, comp, {dis.digest: rec}, env["trust"], protocol_digest=pd, register_digest=REG,
                           trials=TRIALS).blocked_trials == {"t2"}
    other = owner_completion(env, b, {"apr_2": {"verdict": "DISAGREE", "material": True, "trials": ["t1", "t2"],
                                                "note": "another note"}})
    (dis2,) = audit_disagreements(other["body"])
    assert audit_clearance(b, other, {dis2.digest: rec}, env["trust"], protocol_digest=pd, register_digest=REG,
                           trials=TRIALS).blocked_trials == {"t1", "t2"}
    # a decision the completion does not disagree with, or an affected trial without evidence: nothing signed
    for args in (["--decision", "apr_0", "--evidence", str(epath)], ["--decision", "apr_2", "--evidence", str(cpath)]):
        bad = env["tmp"] / f"bad-{args[1]}.json"
        assert reviewer_cli.main(["audit-resolution", "--credential-file", str(env["tmp"] / "owner.cred"),
                                  "--completion", str(cpath), *args, "--outcome", "OPERATOR_UPHELD",
                                  "--out", str(bad)], confirm=typed()) == 2 and not bad.exists()


REG = "sha256:" + "e" * 64


def owner_completion(env, batch, verdicts, minutes=9):
    """The owner fills the service's audit sheet and signs it through the CLI (re-review N01)."""
    from asmh.evals.operator import audit_sheet
    sheet = audit_sheet(batch, protocol_digest=protocol_digest(load_protocol()), register_digest=REG)
    for e in sheet["sampled"]:
        e.update({"verdict": "AGREE", **verdicts.get(e["decision"], {})})
    sheet["audit_minutes"] = minutes
    path, out = env["tmp"] / f"sheet-{len(list(env['tmp'].iterdir()))}.json", env["tmp"] / f"comp-{len(list(env['tmp'].iterdir()))}.json"
    path.write_text(json.dumps(sheet))
    assert reviewer_cli.main(["audit-completion", "--credential-file", str(env["tmp"] / "owner.cred"), "--sheet",
                              str(path), "--out", str(out)], confirm=typed()) == 0
    return json.loads(out.read_text())


def test_the_owner_signs_the_audit_completion_and_an_unaudited_sheet_is_never_signed(env):
    """Re-review N01: the completion covers the batch's sampled decisions with the owner's verdicts and minutes; a
    sheet with a missing verdict, no minutes, a wrong phrase or the service's key signs nothing."""
    b = audit_sample(_population(5), batch_id="batch-7")
    comp = owner_completion(env, b, {}, minutes=14)
    pd = protocol_digest(load_protocol())
    ok = audit_clearance(b, comp, {}, env["trust"], protocol_digest=pd, register_digest=REG, trials=TRIALS)
    assert ok.verified and ok.audit_minutes == 14 and ok.blocked_trials == frozenset()
    from asmh.evals.operator import audit_sheet
    sheet = audit_sheet(b, protocol_digest=pd, register_digest=REG)
    for n, (edit, cred, ok_phrase) in enumerate([
            (lambda s: s.update(audit_minutes=5), "owner", True),                       # no verdicts
            (lambda s: [e.update(verdict="AGREE") for e in s["sampled"]], "owner", True),   # no minutes
            (lambda s: [e.update(verdict="AGREE") for e in s["sampled"]] and s.update(audit_minutes=5), "owner", False),
            (lambda s: [e.update(verdict="AGREE") for e in s["sampled"]] or s.update(audit_minutes=5), "svc", True)]):
        sh = json.loads(json.dumps(sheet))
        edit(sh)
        path, out = env["tmp"] / f"bad-{n}.json", env["tmp"] / f"badout-{n}.json"
        path.write_text(json.dumps(sh))
        assert reviewer_cli.main(["audit-completion", "--credential-file", str(env["tmp"] / f"{cred}.cred"),
                                  "--sheet", str(path), "--out", str(out)], confirm=typed(ok_phrase)) == 2
        assert not out.exists()
