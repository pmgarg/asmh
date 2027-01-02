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


def test_a_no_to_the_protocol_is_a_record_the_verifier_reads_and_authorises_nothing(env):
    from asmh.evals.protocol import REVIEW_DECISIONS
    out = env["tmp"] / "no.json"
    (no,) = set(REVIEW_DECISIONS) - {"APPROVED"}
    assert reviewer_cli.main(["protocol-review", "--credential-file", str(env["tmp"] / "owner.cred"), "--decision", no,
                              "--decision-ref", "owner card", "--out", str(out)], confirm=typed()) == 0
    review = verify_protocol_review(json.loads(out.read_text()), env["trust"])
    assert review.verified and review.decision == no and not review.closed_items
    with pytest.raises(PolicyDenied):
        run_authorised(load_protocol(), review, "SLICE-1")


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


PROTOCOL_YAML = ROOT / "asmh" / "evals" / "contracts" / "vertical-slice-protocol.yaml"
CAND = {"commit": "a1" * 20, "tree": "b2" * 20}
QENV = "sha256:" + "e" * 64


def _run(conclusion="success", commit=CAND["commit"], path=".github/workflows/qualify-slice.yml", rid=42):
    return {"id": rid, "html_url": f"https://github.com/pmgarg/asmh/actions/runs/{rid}", "status": "completed",
            "conclusion": conclusion, "head_sha": commit, "path": path, "repository": {"full_name": "pmgarg/asmh"},
            "event": "workflow_dispatch", "run_attempt": 1}


def _protocol():
    """The shipped protocol: SLICE-1's benchmark-environment item has a registered producer and predicate."""
    from asmh.evals.protocol import qualification_items
    p = load_protocol()
    s = p["slices"][0]
    return p, s["id"], qualification_items(s)[0]


def _archive(report: dict) -> tuple[bytes, dict]:
    import hashlib
    import io
    import zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("qualification-report.json", json.dumps(report))
    data = buf.getvalue()
    from asmh.evals.protocol import qualification_artifact_name
    return data, {"id": 9, "digest": "sha256:" + hashlib.sha256(data).hexdigest(), "workflow_run": {"id": 42},
                  "name": qualification_artifact_name(report.get("slice_id"), report.get("item")), "expired": False}


def _report(arms_env=QENV, **over):
    from asmh.evals.protocol import QUALIFICATION_REPORT_FORMAT, _slice_arms, slice_configuration_digest
    from tests.dev.test_vertical_slice_protocol import PREREG, configurations
    p, sid, item = _protocol()
    confs = configurations(p, p["slices"][0])
    rep = {"format": QUALIFICATION_REPORT_FORMAT, "protocol_digest": protocol_digest(p), "slice_id": sid, "item": item,
           "candidate": CAND, "environment_digest": QENV, "preregistration_digest": PREREG,
           "configuration_digest": slice_configuration_digest(p, sid, confs),
           "producer": {"workflow": ".github/workflows/qualify-slice.yml", "job": "qualify", "run_id": 42,
                        "run_attempt": 1},
           "observations": {"recomputed_environment_digest": QENV, "preregistered_environment_digest": QENV,
                            "configurations": confs,
                            "arm_environments": {a: arms_env for a in _slice_arms(p, p["slices"][0])}}}
    rep.update(over)
    return rep


def _cli_evidence(env, run=None, report=None, name="ev.json", cred="svc.cred", archive=None, art=None):
    p, sid, item = _protocol()
    data, meta = _archive(report or _report())
    (env["tmp"] / "run.json").write_text(json.dumps(run or _run()))
    (env["tmp"] / "art.json").write_text(json.dumps(art or meta))
    (env["tmp"] / "art.zip").write_bytes(archive if archive is not None else data)
    out, rep_out = env["tmp"] / name, env["tmp"] / ("report-" + name)
    rc = reviewer_cli.main(["qualification-evidence", "--credential-file", str(env["tmp"] / cred), "--protocol",
                            str(PROTOCOL_YAML), "--slice", sid, "--item", item, "--run-json",
                            str(env["tmp"] / "run.json"), "--artifact-json", str(env["tmp"] / "art.json"),
                            "--artifact-zip", str(env["tmp"] / "art.zip"), "--out", str(out),
                            "--report-out", str(rep_out)])
    return rc, out, rep_out, (p, sid, item)


@pytest.mark.parametrize("arms_env, result", [(QENV, "PASS"), ("sha256:" + "9" * 64, "FAIL")])
def test_the_evaluation_service_generates_qualification_evidence_from_the_producer_report(env, arms_env, result):
    """CP15-03, CP16-02: the CLI reads the item's producer report from the run's artifact archive, derives the result
    with the item's predicate (no verdict argument exists, a successful run does not decide it), signs it with the
    EVALUATION_SERVICE key and writes the report; exactly that record resolves for the report's candidate and
    environment once the report is in the evidence store."""
    from asmh.core.api import record_digest
    from asmh.evals.protocol import _resolves
    rc, out, rep_out, (p, sid, item) = _cli_evidence(env, report=_report(arms_env))
    assert rc == 0
    rec, rep = json.loads(out.read_text()), json.loads(rep_out.read_text())
    assert rec["body"]["result"] == result and rec["body"]["source"]["kind"] == "PRODUCER_REPORT"
    ref = record_digest(rec["body"])
    store = {ref: rec, record_digest(rep): rep}
    kw = dict(protocol=protocol_digest(p), slice_id=sid, item=item, candidate=CAND, environment=QENV, protocol_doc=p,
              configuration=rec["body"]["configuration_digest"])
    assert _resolves(store.get, ref, env["trust"], result=result, **kw) == \
        ("asmh-evaluation-runner", rec["signer"]["key_id"])
    other = "FAIL" if result == "PASS" else "PASS"
    assert _resolves(store.get, ref, env["trust"], result=other, **kw) is None
    assert _resolves({ref: rec}.get, ref, env["trust"], result=result, **kw) is None          # report not stored
    assert _resolves(store.get, ref, env["trust"], result=result, **{**kw, "protocol_doc": None}) is None


@pytest.mark.parametrize("why, kw", [
    ("another commit", dict(run=_run(commit="c3" * 20))),
    ("not completed", dict(run={**_run(), "status": "in_progress", "conclusion": None})),
    ("another repository", dict(run={**_run(), "repository": {"full_name": "someone/else"}})),
    ("unrelated workflow", dict(run=_run(path=".github/workflows/ci.yml"))),
    ("archive is not the artifact", dict(archive=b"PK not the archive")),
    ("artifact of another run", dict(art={**_archive(_report())[1], "workflow_run": {"id": 41}})),
    ("artifact of another item", dict(art={**_archive(_report())[1], "name": "qualification-report-SLICE-1-x"})),
    ("failed producer run", dict(run=_run(conclusion="failure"))),
    ("push-triggered run", dict(run={**_run(), "event": "push"})),
    ("report of another producer", dict(report=_report(producer={"workflow": ".github/workflows/ci.yml",
                                                                 "job": "python", "run_id": 42, "run_attempt": 1}))),
    ("report without preregistration binding", dict(report=_report(preregistration_digest=None))),
    ("owner key", dict(cred="owner.cred")),
])
def test_qualification_evidence_is_refused_for_anything_but_the_items_own_producer_run(env, why, kw):
    rc, out, rep_out, _ = _cli_evidence(env, **kw)
    assert rc == 2 and not out.exists() and not rep_out.exists(), why


def test_qualification_evidence_reads_the_run_and_artifact_through_gh_api(env, monkeypatch):
    """--run-id/--artifact-id read the run, the artifact and its archive with the evaluation account's gh login; no
    token is passed."""
    import subprocess
    calls, real = [], subprocess.run
    data, meta = _archive(_report())

    def fake(argv, *a, **kw):
        if argv[:2] != ["gh", "api"]:
            return real(argv, *a, **kw)                  # ssh-keygen signing
        calls.append(argv)
        out = {"repos/pmgarg/asmh/actions/runs/42": json.dumps(_run()),
               "repos/pmgarg/asmh/actions/artifacts/9": json.dumps(meta),
               "repos/pmgarg/asmh/actions/artifacts/9/zip": data}[argv[2]]
        return subprocess.CompletedProcess(argv, 0, stdout=out, stderr="" if isinstance(out, str) else b"")
    monkeypatch.setattr(subprocess, "run", fake)
    p, sid, item = _protocol()
    out = env["tmp"] / "gh.json"
    rc = reviewer_cli.main(["qualification-evidence", "--credential-file", str(env["tmp"] / "svc.cred"),
                            "--protocol", str(PROTOCOL_YAML), "--slice", sid, "--item", item, "--run-id", "42",
                            "--artifact-id", "9", "--out", str(out), "--report-out", str(env["tmp"] / "gh-rep.json")])
    assert rc == 0 and [c[2] for c in calls] == ["repos/pmgarg/asmh/actions/runs/42",
                                                 "repos/pmgarg/asmh/actions/artifacts/9",
                                                 "repos/pmgarg/asmh/actions/artifacts/9/zip"]
    assert json.loads(out.read_text())["body"]["source"]["artifact"] == {"id": 9, "digest": meta["digest"]}


