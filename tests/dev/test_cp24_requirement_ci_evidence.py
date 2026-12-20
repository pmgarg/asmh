"""CP24 (internal review of the CP23-01 fix): a hand-written JUnit report with correct-looking provenance counted as
EXECUTED and could make a row VALIDATED (= DONE); local evidence is only builder-attested.

Now: an execution record is LOCAL (the builder's run; anyone with the repository can write it) or CI (downloaded by
`tools/requirement_execution.py ingest-ci RUN_ID` from the GitHub Actions run's `test-results-N` artifact, after the
GitHub API showed the run is pmgarg/asmh's ci.yml run of the candidate commit, the shard job succeeded and the zip
hashes to the artifact digest GitHub reports). Only CI records make a row EXECUTED and VALIDATED; LOCAL records give at
most EXECUTED_LOCAL. The checklist works offline (it re-checks the stored zip against the recorded digest and the XML
against the zip); `verify-ci` re-asks GitHub and is what an independent reviewer runs.

The GitHub API is replaced by tests/dev/cp24_ci_fake.FakeGitHub passed as the `fetch` argument; production's default
fetch is `gh api` (asserted below). The synthetic repository is the one of tests/dev/test_cp24_requirement_map.py."""
from __future__ import annotations

import hashlib
import inspect
import json
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import requirement_checklist as RC  # noqa: E402
import requirement_execution as RE  # noqa: E402
from tests.dev.cp24_ci_fake import FakeGitHub, zip_of  # noqa: E402
from tests.dev.test_cp24_requirement_map import BOTH, Repo, _git, _not_done  # noqa: E402

EXEC = "candidates/integration/phase1-requirement-execution.json"
EVD = "candidates/integration/phase1-execution"


@pytest.fixture
def repo(tmp_path, monkeypatch):
    return Repo(tmp_path / "r", monkeypatch)


def ci_xml(repo: Repo, outcomes: dict, run_id: int, attempt: int = 1, commit: str | None = None,
           github: dict | None = None) -> bytes:
    """The JUnit report tools/run_tests.py writes in a CI shard: commit/tree/dirty plus the GITHUB_* values."""
    p = repo.junit(outcomes, name="_scratch.xml", commit=commit)
    prov = RE.read_embedded(p)
    prov.update({"asmh.github_run_id": str(run_id), "asmh.github_run_attempt": str(attempt),
                 "asmh.github_sha": prov["asmh.commit"], "asmh.github_repository": "pmgarg/asmh",
                 "asmh.github_workflow": "ci", **(github or {})})
    RE.embed(p, prov)
    data = p.read_bytes()
    p.unlink()
    return data


def genuine(repo: Repo, run_id: int = 501, outcomes=None, shards=(0,), **run_kw) -> FakeGitHub:
    gh = FakeGitHub()
    head = run_kw.pop("head_sha", None) or _git(repo.root, "rev-parse", "HEAD")
    gh.add_run(run_id, head, **run_kw)
    for s in shards:
        gh.add_shard(run_id, s, ci_xml(repo, outcomes or BOTH, run_id, commit=head))
    return gh


def ingest_ci(repo: Repo, run_id: int, gh: FakeGitHub, **kw) -> dict:
    return RE.ingest_ci(run_id, root=repo.root, record_path=repo.root / EXEC, fetch=gh, **kw)


def records(repo: Repo) -> list[dict]:
    p = repo.root / EXEC
    return json.loads(p.read_text())["records"] if p.is_file() else []


# ------------------------------------------------------------------------------------------- LOCAL never validates

def test_hand_written_local_junit_with_perfect_provenance_is_never_validated(repo):
    """The reviewer's case: a JUnit file written by hand, with the exact commit/tree/dirty=false provenance and a
    matching digest-bound record, made the row VALIDATED. It is builder-attested only: EXECUTED_LOCAL at most."""
    p = repo.junit(BOTH, name="junit-handwritten.xml")                  # never ran: written by the test itself
    RE.ingest(p, root=repo.root, record_path=repo.root / EXEC)
    r = repo.rows()["FR-XX-01"]
    assert r["status"] == "EXECUTED_LOCAL" and r["reached"] == "EXECUTED_LOCAL", (r["status"], r["reasons"])
    assert r["blocked_on"] == "CODE" and any("LOCAL" in x and "ingest-ci" in x for x in r["reasons"]), r["reasons"]
    a = r["acceptance_tests"][0]
    assert a["ci_executed_nodes"] == [] and sorted(a["executed_nodes"]) == sorted(a["nodes"])
    assert [e["source"] for e in a["execution"]] == ["LOCAL"]
    c = RC.counts(list(repo.rows().values()))
    assert c["all"]["BUILDER_VALIDATED"] == c["all"]["DONE"] == 0 and c["all"]["EXECUTED"] == 0
    assert c["all"]["EXECUTED_LOCAL"] == 1 and c["all"]["reached"]["EXECUTED_LOCAL"] == 1
    assert c["all"]["reached"]["EXECUTED"] == 0
    text = RC.render(list(repo.rows().values()), "1", RC.execution_summary())
    assert "EXECUTED_LOCAL 1" in text and "BUILDER_VALIDATED 0" in text and "LOCAL (builder-attested)" in text


def test_a_record_labelled_ci_by_hand_is_refused(repo):
    """The former `ingest JUNIT --source CI --ci-run URL` let the builder label any report CI. It is gone; a record
    edited to say CI (with or without a run URL) has no GitHub artifact binding and counts for nothing."""
    p = repo.junit(BOTH, name="junit-local.xml")
    with pytest.raises(SystemExit):
        RE.main(["ingest", str(p), "--source", "CI", "--ci-run", "https://github.com/pmgarg/asmh/actions/runs/1"])
    RE.ingest(p, root=repo.root, record_path=repo.root / EXEC)
    d = json.loads((repo.root / EXEC).read_text())
    d["records"][0].update(source="CI", ci_run="https://github.com/pmgarg/asmh/actions/runs/1")
    (repo.root / EXEC).write_text(json.dumps(d))
    r = repo.rows()["FR-XX-01"]
    _not_done(r)
    assert r["reached"] == "TEST_MAPPED" and any("artifact binding" in x for x in r["reasons"]), r["reasons"]


# ------------------------------------------------------------------------------------------- positive control

def test_genuine_ci_record_of_the_candidate_is_validated_and_verify_ci_confirms_it(repo):
    head = _git(repo.root, "rev-parse", "HEAD")
    gh = genuine(repo, 501, shards=(0, 1))
    out = ingest_ci(repo, 501, gh)
    assert out["refused"] == [] and [x["ci"]["shard"] for x in out["recorded"]] == [0, 1]
    rec = out["recorded"][0]
    xml = repo.root / EVD / "ci-501-0.xml"
    assert rec["junit"] == f"{EVD}/ci-501-0.xml" and rec["source"] == "CI" and rec["commit"] == head
    ci = rec["ci"]
    assert ci["run_id"] == 501 and ci["run_attempt"] == 1 and ci["artifact_name"] == "test-results-0"
    assert ci["artifact_id"] == min(gh.artifacts) and ci["artifact_digest"] == gh.artifacts[ci["artifact_id"]]["digest"]
    assert ci["xml_sha256"] == rec["sha256"] == hashlib.sha256(xml.read_bytes()).hexdigest()
    assert ci["repository"] == "pmgarg/asmh" and ci["workflow"] == ".github/workflows/ci.yml" and ci["head_sha"] == head
    assert (repo.root / ci["zip"]).read_bytes() == gh.zips[ci["artifact_id"]]
    assert RE.provenance(repo.root)["asmh.dirty"] == "false"            # the stored evidence is an output, not code
    r = repo.rows()["FR-XX-01"]
    assert r["status"] == "BUILDER_VALIDATED" and r["reached"] == "BUILDER_VALIDATED" and r["blocked_on"] == "REVIEW", \
        r["reasons"]
    a = r["acceptance_tests"][0]
    assert sorted(a["ci_executed_nodes"]) == sorted(a["nodes"])
    assert all(e["source"] == "CI" and e["verification"] == RE.CI_VERIFY_NOTE for e in a["execution"])
    c = RC.counts(list(repo.rows().values()))
    assert c["all"]["BUILDER_VALIDATED"] == 1 and c["all"]["DONE"] == 0 and c["all"]["reached"]["EXECUTED"] == 1
    assert RE.verify_ci(repo.root, repo.root / EXEC, fetch=gh) == {"checked": 2, "problems": []}
    assert RE.verify_ci(repo.root, repo.root / EXEC, fetch=gh, download=True) == {"checked": 2, "problems": []}
    repo.commit("evidence")                                             # the outputs commit keeps it the candidate's
    assert repo.rows()["FR-XX-01"]["status"] == "BUILDER_VALIDATED"
    text = RC.render(list(repo.rows().values()), "1", RC.execution_summary())
    assert "CI run 501 attempt 1" in text and RE.CI_VERIFY_NOTE in text


def test_production_fetch_is_the_real_gh_api(monkeypatch):
    """The tests inject a fake; the production default is `gh api PATH` (no test switch in the production path)."""
    for f in (RE.ingest_ci, RE.verify_ci):
        assert inspect.signature(f).parameters["fetch"].default is RE.gh_api
    seen = []

    def fake_run(cmd, **kw):
        seen.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout=b"{}", stderr=b"")
    monkeypatch.setattr(RE.subprocess, "run", fake_run)
    assert RE.gh_api("repos/pmgarg/asmh/actions/runs/1") == b"{}"
    assert seen == [["gh", "api", "repos/pmgarg/asmh/actions/runs/1"]]
    monkeypatch.setattr(RE.subprocess, "run", lambda cmd, **kw: subprocess.CompletedProcess(cmd, 1, b"", b"404"))
    with pytest.raises(RE.CIRefused, match="gh api"):
        RE.gh_api("repos/pmgarg/asmh/actions/runs/1")


# ------------------------------------------------------------------------------------------- refusals

def test_ci_record_whose_xml_was_edited_is_refused(repo):
    gh = genuine(repo, 502, outcomes={**BOTH, "test_at_fr_xx_01_direct_write_is_refused": "failed"})
    ingest_ci(repo, 502, gh)
    assert repo.rows()["FR-XX-01"]["reached"] == "TEST_MAPPED"         # the CI run shows the failure
    xml = repo.root / EVD / "ci-502-0.xml"
    forged = xml.read_bytes().replace(b'<failure message="boom" />', b"").replace(b'<failure message="boom"/>', b"")
    assert forged != xml.read_bytes()
    xml.write_bytes(forged)                                             # the failure edited out of the report
    r = repo.rows()["FR-XX-01"]
    _not_done(r)
    assert r["reached"] == "TEST_MAPPED" and any("digest" in x for x in r["reasons"]), r["reasons"]
    d = json.loads((repo.root / EXEC).read_text())                      # ... and the record's xml digest/nodes too
    rec = d["records"][0]
    rec["sha256"] = rec["ci"]["xml_sha256"] = hashlib.sha256(forged).hexdigest()
    rec["nodes"] = {k: "passed" for k in rec["nodes"]}
    (repo.root / EXEC).write_text(json.dumps(d))
    r = repo.rows()["FR-XX-01"]
    _not_done(r)
    assert any("not the artifact's report" in x for x in r["reasons"]), r["reasons"]
    assert RE.verify_ci(repo.root, repo.root / EXEC, fetch=gh)["problems"]


def test_ci_artifact_whose_zip_does_not_hash_to_the_reported_digest_is_refused(repo):
    gh = FakeGitHub()
    head = _git(repo.root, "rev-parse", "HEAD")
    gh.add_run(503, head)
    gh.add_shard(503, 0, ci_xml(repo, BOTH, 503), digest="sha256:" + "0" * 64)
    out = ingest_ci(repo, 503, gh)
    assert out["recorded"] == [] and "digest" in out["refused"][0]["reason"], out
    gh.artifacts[min(gh.artifacts)]["digest"] = None                    # an artifact without a reported digest
    out = ingest_ci(repo, 503, gh)
    assert out["recorded"] == [] and "digest" in out["refused"][0]["reason"], out
    assert records(repo) == [] and not list((repo.root / EVD).glob("ci-503-*"))
    _not_done(repo.rows()["FR-XX-01"])
    gh = genuine(repo, 504)                                             # offline: a record whose digest was edited
    ingest_ci(repo, 504, gh)
    d = json.loads((repo.root / EXEC).read_text())
    d["records"][0]["ci"]["artifact_digest"] = "sha256:" + "1" * 64
    (repo.root / EXEC).write_text(json.dumps(d))
    r = repo.rows()["FR-XX-01"]
    _not_done(r)
    assert any("artifact digest" in x for x in r["reasons"]), r["reasons"]


def test_ci_run_of_another_commit_is_refused(repo):
    old = _git(repo.root, "rev-parse", "HEAD")
    (repo.root / "asmh/x.py").write_text("X = 7\n", encoding="utf-8")
    repo.commit("code change after the run")
    gh = genuine(repo, 505, head_sha=old)                               # a genuine run, of the previous code
    with pytest.raises(RE.CIRefused, match="not the candidate"):
        ingest_ci(repo, 505, gh)
    gh = FakeGitHub()                                                   # run of the candidate, report of another commit
    gh.add_run(506, _git(repo.root, "rev-parse", "HEAD"))
    gh.add_shard(506, 0, ci_xml(repo, BOTH, 506, commit=old))
    out = ingest_ci(repo, 506, gh)
    assert out["recorded"] == [] and "commit" in out["refused"][0]["reason"], out
    assert records(repo) == []
    _not_done(repo.rows()["FR-XX-01"])


@pytest.mark.parametrize("run_kw,xml_github,why", [
    ({"repository": "someone/asmh"}, None, "repository"),
    ({"head_repository": "someone/asmh"}, None, "repository"),
    ({"path": ".github/workflows/kvm-real.yml"}, None, "workflow"),
    ({"path": ".github/workflows/ci.yml@refs/heads/x"}, None, "workflow"),
    ({"status": "in_progress"}, None, "not finished"),
    ({}, {"asmh.github_repository": "someone/asmh"}, "embedded"),
    ({}, {"asmh.github_run_id": "999"}, "embedded"),
])
def test_ci_run_of_another_repository_or_workflow_is_refused(repo, run_kw, xml_github, why):
    gh = FakeGitHub()
    gh.add_run(507, _git(repo.root, "rev-parse", "HEAD"), **run_kw)
    gh.add_shard(507, 0, ci_xml(repo, BOTH, 507, github=xml_github))
    try:
        out = ingest_ci(repo, 507, gh)
    except RE.CIRefused as ex:
        assert why in str(ex)
    else:
        assert out["recorded"] == [] and why in out["refused"][0]["reason"], out
    assert records(repo) == []
    _not_done(repo.rows()["FR-XX-01"])


def test_failed_shard_job_is_refused_and_its_artifact_is_not_used(repo):
    """Run 50451566992's shape: shard 0's job failed (2 setup errors) while its artifact exists."""
    gh = FakeGitHub()
    gh.add_run(508, _git(repo.root, "rev-parse", "HEAD"), conclusion="failure")
    a0 = gh.add_shard(508, 0, ci_xml(repo, BOTH, 508), conclusion="failure")
    gh.add_shard(508, 1, ci_xml(repo, {"test_overhead_formula_component": "passed"}, 508))
    out = ingest_ci(repo, 508, gh)
    assert [x["shard"] for x in out["refused"]] == [0] and "failure" in out["refused"][0]["reason"], out
    assert [x["ci"]["shard"] for x in out["recorded"]] == [1]
    assert f"repos/pmgarg/asmh/actions/artifacts/{a0}/zip" not in gh.calls   # never downloaded
    assert not (repo.root / EVD / "ci-508-0.xml").exists()
    r = repo.rows()["FR-XX-01"]
    _not_done(r)
    assert r["reached"] == "TEST_MAPPED", r["reasons"]
    d = json.loads((repo.root / EXEC).read_text())                      # a record edited to claim the failed job
    d["records"][0]["ci"]["job_conclusion"] = "failure"
    (repo.root / EXEC).write_text(json.dumps(d))
    assert any("job" in p for p in RE.verify(repo.root, repo.root / EXEC)[1])


@pytest.mark.parametrize("member", ["other.xml", "../test-results-0.xml", None])
def test_artifact_zip_with_an_unexpected_member_is_refused(repo, member):
    gh = FakeGitHub()
    gh.add_run(509, _git(repo.root, "rev-parse", "HEAD"))
    xml = ci_xml(repo, BOTH, 509)
    if member is None:                                                  # the expected member plus a second one
        import io
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("test-results-0.xml", xml)
            z.writestr("extra.xml", xml)
        gh.add_shard(509, 0, xml, zip_bytes=buf.getvalue())
    else:
        gh.add_shard(509, 0, xml, member=member)
    out = ingest_ci(repo, 509, gh)
    assert out["recorded"] == [] and "member" in out["refused"][0]["reason"], out


# ------------------------------------------------------------------------------------------- verify-ci, trust anchor

def test_verify_ci_detects_what_the_offline_checklist_cannot(repo):
    """ALTERED TOGETHER WITH ITS OWN METADATA: a builder forges xml + zip + record consistently (no GitHub run made
    them). Offline that is indistinguishable; verify-ci asks GitHub and refuses it. Also: an artifact re-uploaded with
    another digest, a run whose head moved, a re-download whose bytes differ, an expired artifact."""
    gh = genuine(repo, 510)
    ingest_ci(repo, 510, gh)
    assert RE.verify_ci(repo.root, repo.root / EXEC, fetch=gh)["problems"] == []
    # forge: new report (a failure removed), new zip, new digest, record rewritten to match each other
    xml = ci_xml(repo, BOTH, 510)
    z = zip_of("test-results-0.xml", xml + b"\n")
    (repo.root / EVD / "ci-510-0.xml").write_bytes(xml + b"\n")
    (repo.root / EVD / "ci-510-0.zip").write_bytes(z)
    d = json.loads((repo.root / EXEC).read_text())
    rec = d["records"][0]
    rec["sha256"] = rec["ci"]["xml_sha256"] = hashlib.sha256(xml + b"\n").hexdigest()
    rec["ci"]["artifact_digest"] = "sha256:" + hashlib.sha256(z).hexdigest()
    (repo.root / EXEC).write_text(json.dumps(d))
    assert repo.rows()["FR-XX-01"]["status"] == "BUILDER_VALIDATED"           # offline: consistent (named residual) ...
    probs = RE.verify_ci(repo.root, repo.root / EXEC, fetch=gh)["problems"]
    assert len(probs) == 1 and "digest" in probs[0], probs              # ... GitHub disagrees
    # the genuine files back; then GitHub's side changes
    aid = rec["ci"]["artifact_id"]
    (repo.root / EVD / "ci-510-0.zip").write_bytes(gh.zips[aid])
    with zipfile.ZipFile(repo.root / EVD / "ci-510-0.zip") as zf:
        (repo.root / EVD / "ci-510-0.xml").write_bytes(zf.read("test-results-0.xml"))
    rec["sha256"] = rec["ci"]["xml_sha256"] = hashlib.sha256((repo.root / EVD / "ci-510-0.xml").read_bytes()).hexdigest()
    rec["ci"]["artifact_digest"] = gh.artifacts[aid]["digest"]
    (repo.root / EXEC).write_text(json.dumps(d))
    assert RE.verify_ci(repo.root, repo.root / EXEC, fetch=gh, download=True)["problems"] == []
    gh.zips[aid] = zip_of("test-results-0.xml", b"<testsuite/>")      # served bytes differ from what was ingested
    assert any("download" in p for p in RE.verify_ci(repo.root, repo.root / EXEC, fetch=gh, download=True)["problems"])
    gh.artifacts[aid]["expired"] = True
    assert any("expired" in p for p in RE.verify_ci(repo.root, repo.root / EXEC, fetch=gh)["problems"])
    gh.artifacts[aid]["expired"] = False
    head = gh.runs[510]["head_sha"]
    gh.runs[510]["head_sha"] = "f" * 40
    assert any("head_sha" in p for p in RE.verify_ci(repo.root, repo.root / EXEC, fetch=gh)["problems"])
    gh.runs[510]["head_sha"] = head
    assert RE.verify_ci(repo.root, repo.root / EXEC, fetch=gh)["problems"] == []
    del gh.artifacts[aid]
    assert any("artifact" in p for p in RE.verify_ci(repo.root, repo.root / EXEC, fetch=gh)["problems"])


def test_ci_evidence_trust_anchor_probes(repo, tmp_path):
    """ABSENT (the stored zip or xml removed), EMPTY (an empty report), OLDER COPY (an older run's record of the
    previous commit restored), ALTERNATE PATH (the record pointing at a file outside its ci-<run>-<n> name, or a symlink
    out of the evidence directory). ALTERED TOGETHER WITH ITS OWN METADATA: test_verify_ci_detects_... above."""
    gh = genuine(repo, 511)
    ingest_ci(repo, 511, gh)
    base = json.loads((repo.root / EXEC).read_text())
    xml, zp = repo.root / EVD / "ci-511-0.xml", repo.root / EVD / "ci-511-0.zip"
    xb, zb = xml.read_bytes(), zp.read_bytes()
    assert repo.rows()["FR-XX-01"]["status"] == "BUILDER_VALIDATED"           # positive control
    zp.unlink()
    assert any("zip" in x for x in repo.rows()["FR-XX-01"]["reasons"])  # absent zip
    zp.write_bytes(zb)
    xml.unlink()
    _not_done(repo.rows()["FR-XX-01"])                                  # absent xml
    xml.write_bytes(b"")
    _not_done(repo.rows()["FR-XX-01"])                                  # empty
    xml.write_bytes(xb)
    assert repo.rows()["FR-XX-01"]["status"] == "BUILDER_VALIDATED"
    alt = repo.root / EVD / "renamed.xml"                               # alternate path inside the directory
    alt.write_bytes(xb)
    d = json.loads(json.dumps(base))
    d["records"][0]["junit"] = f"{EVD}/renamed.xml"
    (repo.root / EXEC).write_text(json.dumps(d))
    assert any("ci-511-0" in x for x in repo.rows()["FR-XX-01"]["reasons"])
    outside = tmp_path / "z.zip"                                        # alternate root: a symlinked zip
    outside.write_bytes(zb)
    zp.unlink()
    zp.symlink_to(outside)
    (repo.root / EXEC).write_text(json.dumps(base))
    _not_done(repo.rows()["FR-XX-01"])
    zp.unlink()
    zp.write_bytes(zb)
    assert repo.rows()["FR-XX-01"]["status"] == "BUILDER_VALIDATED"
    (repo.root / "asmh/x.py").write_text("X = 8\n", encoding="utf-8")   # older copy: the code moves on
    repo.commit("next")
    r = repo.rows()["FR-XX-01"]
    _not_done(r)
    assert any("stale" in x for x in r["reasons"]), r["reasons"]


def test_handoff_documents_are_prose_that_no_code_or_test_reads():
    """The hand-off documents may change after the candidate's CI run only because nothing executable reads them."""
    import subprocess
    from pathlib import Path
    root = Path(__file__).resolve().parents[2]
    sys_path = root / "tools"
    import importlib.util
    spec = importlib.util.spec_from_file_location("requirement_execution_h", sys_path / "requirement_execution.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    assert m.HANDOFF_DOCS and all(d.endswith(".md") and d.startswith("candidates/integration/") for d in m.HANDOFF_DOCS)
    for d in m.HANDOFF_DOCS:
        name = Path(d).name
        r = subprocess.run(["git", "-C", str(root), "grep", "-l", "-F", name, "--", "asmh", "tools", "tests",
                            ".github", "governance", "evals"], capture_output=True, text=True)
        users = [f for f in r.stdout.split() if f not in ("tools/requirement_execution.py",
                                                         "tests/dev/test_cp24_requirement_ci_evidence.py")]
        assert users == [], (d, users)
