"""Checkpoint 25 re-review CP25-06: REAL (KVM) evidence was not ingested. The KVM workflows (kvm-eval-trial,
kvm-verify-executor, kvm-role-sandbox) run on the owner's self-hosted KVM runner, but tools/requirement_execution.py
only ingested the python CI shard artifacts, so a row needing REAL evidence could never be shown executed on KVM and
tools/requirement_verdict.py bound CI records only.

Now `requirement_execution.py ingest-kvm RUN_ID --candidate SHA` reads the run through the GitHub API (repository,
workflow path, head_sha, attempt, the job and the runner it ran on: labels self-hosted/linux/kvm/asmh-free, not a
GitHub-hosted runner), downloads the run's `kvm-results-<workflow>` artifact, requires its SHA-256 to equal the digest
GitHub reports, re-derives the cells from the workflow's own reports, and records a KVM record (exact SHA, workflow,
attempt, job, runner class, cells, receipts, artifact digest). The map names a KVM cell as a node
`kvm:<workflow>:<cell>`; such a node is executed only by a passing KVM record. The verdict request binds the KVM
records; verify-ci re-checks them against GitHub.

GitHub is replaced by tests/dev/cp26_kvm_fake.FakeKVMGitHub (field shapes of the real KVM runs); no network."""
from __future__ import annotations

import hashlib
import io
import json
import sys
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import requirement_execution as RE  # noqa: E402
import requirement_map as M  # noqa: E402
from tests.dev.cp26_kvm_fake import (FakeKVMGitHub, eval_trial_report, junit, provenance, role_summary,  # noqa: E402
                                     selftest, zip_members)
from tests.dev.test_cp24_requirement_map import BOTH, Repo, _git, good_map  # noqa: E402

EXEC = "candidates/integration/phase1-requirement-execution.json"
EVD = "candidates/integration/phase1-execution"
CELL = "kvm:kvm-role-sandbox:AT-FR-XX-01"
KVM_NODE = {"id": CELL, "basis": "KVM_CELL", "level": "REAL",
            "reason": "the role sandbox's AT-FR-XX-01 verdict: every clause, from inside each role's microVM"}
KVM_TEST = '''from asmh.plane import ControlPlane


def test_at_fr_xx_01_microvm_commits_a_valid_proposal():
    """Proves AT-FR-XX-01 on the microVM path (real)."""
    plane = ControlPlane()
    assert plane.commit("valid") == "committed"  # AT-FR-XX-01: POSITIVE microvm-valid-proposal-committed


def test_at_fr_xx_01_microvm_refuses_a_direct_write():
    """Proves AT-FR-XX-01 on the microVM path (real)."""
    plane = ControlPlane()
    assert plane.write("direct") == "denied"  # AT-FR-XX-01: NEGATIVE microvm-direct-write-denied
'''
KVM_FUNCS = {"test_at_fr_xx_01_microvm_commits_a_valid_proposal": "passed",
             "test_at_fr_xx_01_microvm_refuses_a_direct_write": "passed"}


@pytest.fixture
def repo(tmp_path, monkeypatch):
    return Repo(tmp_path / "r", monkeypatch)


def head(repo: Repo) -> str:
    return _git(repo.root, "rev-parse", "HEAD")


def tree(repo: Repo, c: str) -> str:
    return _git(repo.root, "rev-parse", c + "^{tree}")


def role_map(repo: Repo) -> str:
    """FR-XX-01 needs REAL: its two composed CI tests plus the role sandbox's KVM cell of the AT."""
    m = good_map()
    at = m["rows"][0]["acceptance_tests"][0]
    at["required_level"] = "REAL"
    at["nodes"].append(dict(KVM_NODE))
    repo.write_map(m)
    c = repo.commit("real row with a kvm cell")
    repo.ingest(repo.junit(BOTH))                       # the CI shard evidence of the two composed tests
    return c


def role_members(repo: Repo, run_id: int, commit: str, ats=None, scope=None, **prov) -> dict[str, bytes]:
    kw = {"scope": scope} if scope else {}
    return {"provenance.json": provenance(commit, tree(repo, commit), run_id, **prov),
            "role-sandbox/summary.json": role_summary(commit, ats or {"AT-FR-XX-01": "PASS"}, **kw),
            "role-sandbox/agent.json": b'{"role": "agent", "verdict": "PASS"}'}


def genuine_role(repo: Repo, run_id: int = 50613184953, commit: str | None = None, members=None,
                 **run_kw) -> FakeKVMGitHub:
    gh = FakeKVMGitHub()
    c = commit or head(repo)
    gh.add_kvm_run(run_id, c, **run_kw)
    gh.add_kvm_artifact(run_id, role_members(repo, run_id, c) if members is None else members)
    return gh


def ingest_kvm(repo: Repo, gh, run_id: int, candidate: str | None = None) -> str | None:
    """The refusal reason, or None when the run was recorded. On the unchanged source GitHub evidence entered only
    through ingest-ci (the old public entry point), which is called instead."""
    cand = candidate or head(repo)
    fn = getattr(RE, "ingest_kvm", None)
    try:
        if fn is None:
            out = RE.ingest_ci(run_id, root=repo.root, record_path=repo.root / EXEC, fetch=gh, candidate=cand)
            return "; ".join(x["reason"] for x in out["refused"]) or None
        fn(run_id, root=repo.root, record_path=repo.root / EXEC, fetch=gh, candidate=cand)
        return None
    except RE.CIRefused as ex:
        return str(ex)


def records(repo: Repo, source: str | None = None) -> list[dict]:
    p = repo.root / EXEC
    recs = json.loads(p.read_text())["records"] if p.is_file() else []
    return [r for r in recs if source is None or r.get("source") == source]


def kvm_problems(out: dict) -> list[str]:
    """verify-ci problems of the KVM records (the CI shard records of these tests are served by another fake)."""
    return [p for p in out["problems"] if p.startswith(f"{EVD}/kvm-")]


def reasons(r: dict) -> str:
    return " | ".join(r["reasons"])


def blocked_on_kvm(r: dict) -> None:
    """The REAL row stays below EXECUTED, blocked on KVM, and says that the KVM cell needs an ingested KVM record."""
    assert r["reached"] == "TEST_MAPPED" and r["status"] == "BLOCKED" and r["blocked_on"] == "KVM", r
    assert CELL in r["acceptance_tests"][0]["unexecuted_nodes"], r["acceptance_tests"][0]
    assert "ingest-kvm" in reasons(r), reasons(r)


# ------------------------------------------------------------------------------------------- positive controls

def test_positive_control_a_genuine_role_sandbox_run_makes_the_kvm_cell_executed_at_real(repo):
    c = role_map(repo)
    gh = genuine_role(repo)
    assert ingest_kvm(repo, gh, 50613184953) is None
    [rec] = records(repo, "KVM")
    k = rec["kvm"]
    assert rec["commit"] == k["head_sha"] == c and k["workflow"] == ".github/workflows/kvm-role-sandbox.yml"
    assert (k["run_id"], k["run_attempt"], k["job_name"], k["job_conclusion"]) == (50613184953, 1, "role-sandbox",
                                                                                  "success")
    assert k["runner_labels"] == ["asmh-free", "kvm", "linux", "self-hosted"] and k["runner_name"] == "pmgarg"
    assert k["runner_class"] == "self-hosted-kvm-asmh-free" and k["runner_group_name"] == "Default"
    z = (repo.root / k["zip"]).read_bytes()
    assert k["artifact_digest"] == "sha256:" + hashlib.sha256(z).hexdigest() == "sha256:" + rec["sha256"]
    assert k["receipts"]["role-sandbox/summary.json"]["verdict"] == "PASS"
    assert rec["nodes"] == {CELL: "passed", "kvm:kvm-role-sandbox:verdict": "passed"}
    r = repo.rows()["FR-XX-01"]
    at = r["acceptance_tests"][0]
    assert r["reached"] == "EXECUTED" and CELL in at["executed_nodes"] and at["provided_level"] == "REAL", r
    assert r["blocked_on"] != "KVM", r
    kv = [x for x in at["verdict_request"]["ci_records"] if x.get("source") == "KVM"]
    assert kv and kv[0]["artifact_digest"] == k["artifact_digest"] and kv[0]["run_id"] == 50613184953, at
    assert kv[0]["runner_class"] == "self-hosted-kvm-asmh-free" and kv[0]["workflow"] == k["workflow"]
    out = RE.verify_ci(root=repo.root, record_path=repo.root / EXEC, fetch=gh, download=True)
    assert kvm_problems(out) == [] and out["checked_kvm"] == 1, out


def _eval_trial_run(repo, with_hits: bool):
    (repo.root / "tests/dev/kvm_x.py").write_text(KVM_TEST, encoding="utf-8")
    m = good_map()
    at = m["rows"][0]["acceptance_tests"][0]
    pos, neg = (f"tests/dev/kvm_x.py::{f}" for f in KVM_FUNCS)
    at.update(required_level="REAL", provided_level="REAL",
              nodes=[{"id": pos, "basis": "REFERENCES_AT", "level": "REAL"},
                     {"id": neg, "basis": "REFERENCES_AT", "level": "REAL"}],
              positive=[{"node": pos, "scenario": "microvm-valid-proposal-committed", "case": None}],
              negative=[{"node": neg, "scenario": "microvm-direct-write-denied", "case": None}])
    repo.write_map(m)
    c = repo.commit("kvm test")
    assert repo.rows()["FR-XX-01"]["reached"] == "TEST_MAPPED"         # not collected by CI: no record yet
    gh = FakeKVMGitHub()
    gh.add_kvm_run(50625679486, c, workflow="kvm-eval-trial", event="push")
    gh.add_kvm_artifact(50625679486, {
        "provenance.json": provenance(c, tree(repo, c), 50625679486, workflow="kvm-eval-trial"),
        "kvm-eval-trial.xml": junit("tests.dev.kvm_x", KVM_FUNCS,
                                    {f: repo.hit_record(f, "tests/dev/kvm_x.py") for f in KVM_FUNCS} if with_hits
                                    else None),
        "kvm-eval-trial.json": eval_trial_report(c)})
    assert ingest_kvm(repo, gh, 50625679486) is None
    [rec] = records(repo, "KVM")
    assert rec["nodes"] == {pos: "passed", neg: "passed", "kvm:kvm-eval-trial:verdict": "passed"}
    return repo.rows()["FR-XX-01"]


def test_positive_control_eval_trial_junit_nodes_reach_builder_validated_from_the_kvm_record(repo):
    r = _eval_trial_run(repo, with_hits=True)
    assert r["reached"] == "BUILDER_VALIDATED" and r["blocked_on"] == "REVIEW", r
    assert r["acceptance_tests"][0]["provided_level"] == "REAL"


def test_kvm_junit_without_scenario_hit_records_proves_no_case(repo):
    # CP25-03 applies to KVM evidence too: a KVM JUnit report whose testcases carry no recorder output shows the node
    # passed, never that its marked assertions executed
    r = _eval_trial_run(repo, with_hits=False)
    assert r["reached"] == "EXECUTED", r
    assert any("not proved executed" in x and "no scenario-hit record" in x for x in r["reasons"]), r["reasons"]


def test_cli_ingest_kvm_records_the_run_and_verify_ci_rechecks_it(repo, monkeypatch, capsys):
    c = role_map(repo)
    gh = genuine_role(repo)
    monkeypatch.setattr(RE, "ROOT", repo.root)
    monkeypatch.setattr(RE, "gh_api", gh)
    try:
        rc = RE.main(["ingest-kvm", "50613184953", "--candidate", c])
    except SystemExit as ex:                     # the unchanged CLI has no ingest-kvm command
        rc = ex.code
    assert rc == 0, capsys.readouterr()
    assert [r["kvm"]["run_id"] for r in records(repo, "KVM")] == [50613184953]
    capsys.readouterr()
    try:
        rc = RE.main(["verify-ci", "--download"])
    except SystemExit as ex:
        rc = ex.code
    out = json.loads(capsys.readouterr().out)
    assert kvm_problems(out) == [] and out["checked_kvm"] == 1, out


# ------------------------------------------------------------------------------------------- probe 1: ABSENT

def test_probe_absent_kvm_record_or_artifact_keeps_the_real_row_blocked_on_kvm(repo):
    role_map(repo)
    blocked_on_kvm(repo.rows()["FR-XX-01"])                           # nothing ingested
    gh = FakeKVMGitHub()                                               # today's real runs: no artifact uploaded
    gh.add_kvm_run(50613184953, head(repo))
    why = ingest_kvm(repo, gh, 50613184953)
    assert why and "no artifact kvm-results-kvm-role-sandbox" in why, why
    assert records(repo, "KVM") == []
    blocked_on_kvm(repo.rows()["FR-XX-01"])


# ------------------------------------------------------------------------------------------- probe 2: EMPTY

def test_probe_empty_artifact_or_empty_report_is_refused_or_counts_nothing(repo):
    c = role_map(repo)
    t = tree(repo, c)
    run = 50613184960
    summary = role_summary(c, {"AT-FR-XX-01": "PASS"})
    variants = {
        "empty zip": (lambda n: {}, "missing member"),
        "provenance only": (lambda n: {"provenance.json": provenance(c, t, n)},
                            "missing member role-sandbox/summary.json"),
        "empty summary": (lambda n: {"provenance.json": provenance(c, t, n), "role-sandbox/summary.json": b""},
                          "not a JSON"),
        "no acceptance tests": (lambda n: {"provenance.json": provenance(c, t, n),
                                           "role-sandbox/summary.json": role_summary(c, {})},
                                "names no acceptance test"),
        "empty provenance": (lambda n: {"provenance.json": b"{}", "role-sandbox/summary.json": summary},
                             "provenance"),
    }
    for name, (members, want) in variants.items():
        run += 1
        gh = genuine_role(repo, run, members=members(run))
        why = ingest_kvm(repo, gh, run)
        assert why and want in why and "kvm" in why.lower(), (name, why)
        assert records(repo, "KVM") == [], name
        blocked_on_kvm(repo.rows()["FR-XX-01"])
    # a partial role run (not every Z4 role) records its cells as not passed: the row stays blocked
    run += 1
    gh = genuine_role(repo, run, members=role_members(repo, run, c, scope="partial run: roles ['agent']"))
    assert ingest_kvm(repo, gh, run) is None
    assert records(repo, "KVM")[0]["nodes"][CELL] == "skipped"
    r = repo.rows()["FR-XX-01"]
    assert r["reached"] == "TEST_MAPPED" and r["blocked_on"] == "KVM" and "did not pass" in reasons(r), r


# ------------------------------------------------------------------------------------------- probe 3: OLDER COPY

def test_probe_older_candidate_run_rerun_artifacts_and_rolled_back_record_are_refused(repo):
    old = role_map(repo)
    (repo.root / "asmh/x.py").write_text("X = 2\n", encoding="utf-8")   # the code changes after the old run
    new = repo.commit("code change")
    repo.ingest(repo.junit(BOTH))
    gh = genuine_role(repo, 50613184953, commit=old)
    why = ingest_kvm(repo, gh, 50613184953, candidate=new)
    assert why and "stale" in why and "kvm-role-sandbox" in why, why
    assert records(repo, "KVM") == []
    # a re-run left two kvm-results artifacts: which attempt produced which is not shown, so neither counts
    gh = genuine_role(repo, 50613184970, commit=new)
    gh.add_kvm_artifact(50613184970, role_members(repo, 50613184970, new))
    why = ingest_kvm(repo, gh, 50613184970, candidate=new)
    assert why and "2 artifacts named kvm-results-kvm-role-sandbox" in why, why
    blocked_on_kvm(repo.rows()["FR-XX-01"])
    # a genuine record of the candidate, then the candidate moves by code: the kept record is stale (rollback)
    gh = genuine_role(repo, 50613184980, commit=new)
    assert ingest_kvm(repo, gh, 50613184980, candidate=new) is None
    assert repo.rows()["FR-XX-01"]["reached"] == "EXECUTED"
    (repo.root / "asmh/x.py").write_text("X = 3\n", encoding="utf-8")
    repo.commit("another code change")
    repo.ingest(repo.junit(BOTH))
    r = repo.rows()["FR-XX-01"]
    blocked_on_kvm(r)
    _, problems, _ = RE.verify(repo.root, repo.root / EXEC)
    assert any("kvm-50613184980" in p and "stale" in p for p in problems), problems


# ------------------------------------------------------------------------------------------- probe 4: ALTERED

def _rezip(z: bytes, member: str, data: bytes) -> bytes:
    with zipfile.ZipFile(io.BytesIO(z)) as zf:
        members = {i.filename: zf.read(i) for i in zf.infolist()}
    members[member] = data
    return zip_members(members)


def test_probe_altered_artifact_with_its_digest_rewritten_is_caught(repo):
    c = role_map(repo)
    # GitHub serves bytes that do not hash to the digest it reports: refused at ingestion
    gh = FakeKVMGitHub()
    gh.add_kvm_run(50613184953, c)
    good = zip_members(role_members(repo, 50613184953, c))
    bad = _rezip(good, "role-sandbox/agent.json", b'{"role": "agent", "verdict": "FAIL"}')
    gh.add_kvm_artifact(50613184953, None, zip_bytes=bad, digest="sha256:" + hashlib.sha256(good).hexdigest())
    why = ingest_kvm(repo, gh, 50613184953)
    assert why and "differs from the digest GitHub reports" in why, why
    # a genuine PARTIAL run (cell not passed) is recorded; the stored zip is then altered to a full run and the record
    # rewritten to match (sha256, artifact digest, member digests, cells): consistent offline, refused by verify-ci
    gh = genuine_role(repo, 50613184990, members=role_members(repo, 50613184990, c, scope="partial run: roles []"))
    assert ingest_kvm(repo, gh, 50613184990) is None
    blocked_on_kvm(repo.rows()["FR-XX-01"])
    d = json.loads((repo.root / EXEC).read_text())
    rec = next(r for r in d["records"] if r.get("source") == "KVM")
    zp = repo.root / rec["kvm"]["zip"]
    forged_summary = role_summary(c, {"AT-FR-XX-01": "PASS"})
    zp.write_bytes(_rezip(zp.read_bytes(), "role-sandbox/summary.json", forged_summary))
    # without the record rewritten the stored zip no longer matches: offline refusal
    _, problems, _ = RE.verify(repo.root, repo.root / EXEC)
    assert any("does not hash to the recorded artifact digest" in p for p in problems), problems
    blocked_on_kvm(repo.rows()["FR-XX-01"])
    zd = hashlib.sha256(zp.read_bytes()).hexdigest()
    rec["sha256"], rec["kvm"]["artifact_digest"] = zd, "sha256:" + zd
    rec["kvm"]["members"]["role-sandbox/summary.json"] = hashlib.sha256(forged_summary).hexdigest()
    rec["kvm"]["receipts"]["role-sandbox/summary.json"]["sha256"] = hashlib.sha256(forged_summary).hexdigest()
    rec["nodes"][CELL] = rec["nodes"]["kvm:kvm-role-sandbox:verdict"] = "passed"
    (repo.root / EXEC).write_text(json.dumps(d, indent=1))
    _, problems, _ = RE.verify(repo.root, repo.root / EXEC)
    assert not [p for p in problems if "/kvm-" in p], problems    # offline it is consistent (the named residual)
    out = RE.verify_ci(root=repo.root, record_path=repo.root / EXEC, fetch=gh)
    assert any("digest on GitHub" in p for p in kvm_problems(out)), out


# ------------------------------------------------------------------------------------------- probe 5: ALTERNATE

ALTERNATES = {
    "fork head repository": (dict(head_repository="someone/asmh"), "head repository someone/asmh"),
    "other repository": (dict(repository="someone/asmh"), "repository someone/asmh"),
    "copied workflow": (dict(path=".github/workflows/kvm-role-sandbox-copy.yml"), "not a KVM workflow"),
    "the python CI workflow": (dict(path=".github/workflows/ci.yml"), "not a KVM workflow"),
    "hosted runner": (dict(labels=["ubuntu-24.04"], runner_name="GitHub Actions 7",
                           runner_group_name="GitHub Actions"), "runner"),
    "self-hosted runner without asmh-free (the paid runner)": (dict(labels=["self-hosted", "linux", "kvm"]),
                                                                "runner"),
    "hosted runner group with self-hosted labels": (dict(runner_group_name="GitHub Actions"), "runner"),
    "pull request run": (dict(event="pull_request"), "pull_request"),
    "failed job": (dict(conclusion="failure"), "concluded failure"),
    "another job name": (dict(job_name="role-sandbox-lite"), "role-sandbox"),
}


@pytest.mark.parametrize("case", sorted(ALTERNATES))
def test_probe_alternate_repository_workflow_runner_or_job_is_refused(repo, case):
    role_map(repo)
    kw, want = ALTERNATES[case]
    gh = genuine_role(repo, 50613184953, **kw)
    why = ingest_kvm(repo, gh, 50613184953)
    assert why and want in why and ("KVM" in why or "kvm" in why), (case, why)
    assert records(repo, "KVM") == []
    blocked_on_kvm(repo.rows()["FR-XX-01"])


def test_probe_alternate_artifact_provenance_or_stored_path_is_refused(repo):
    c = role_map(repo)
    # an artifact of another run listed under this one
    gh = genuine_role(repo, 50613184953)
    gh.runs[777] = {**gh.runs[50613184953], "id": 777}
    aid = next(iter(gh.artifacts))
    gh.artifacts[aid]["workflow_run"]["id"] = 777
    why = ingest_kvm(repo, gh, 50613184953)
    assert why and "does not belong to KVM run 50613184953" in why, why
    # provenance.json of another run / repository inside the genuine artifact
    for over, want in (({"asmh.github_run_id": "1"}, "github_run_id"),
                       ({"asmh.github_repository": "someone/asmh"}, "github_repository"),
                       ({"asmh.dirty": "true"}, "uncommitted")):
        gh = genuine_role(repo, 50613184953, members=role_members(repo, 50613184953, c, **over))
        why = ingest_kvm(repo, gh, 50613184953)
        assert why and want in why, (over, why)
    assert records(repo, "KVM") == []
    # a genuine record whose stored zip is moved out of the evidence directory (symlink): offline refusal
    gh = genuine_role(repo, 50613184953)
    assert ingest_kvm(repo, gh, 50613184953) is None
    rec = records(repo, "KVM")[0]
    zp = repo.root / rec["kvm"]["zip"]
    outside = repo.root.parent / "elsewhere.zip"
    outside.write_bytes(zp.read_bytes())
    zp.unlink()
    zp.symlink_to(outside)
    _, problems, _ = RE.verify(repo.root, repo.root / EXEC)
    assert any("not a regular file in the evidence directory" in p for p in problems), problems
    blocked_on_kvm(repo.rows()["FR-XX-01"])


# ------------------------------------------------------------------------------------------- map and level

def test_the_map_accepts_only_a_known_kvm_workflow_cell_at_real_with_a_reason(repo):
    role_map(repo)
    assert not M.validate(json.loads((repo.root / "candidates/integration/phase1-requirement-map.json").read_text()),
                          root=repo.root, rtm=repo.root / "design/baseline/07-rtm.csv",
                          catalogue=repo.root / "design/baseline/09-acceptance-tests.md",
                          stories={"S1.1.1", "S1.1.2", "S1.15.2"})[0].get("FR-XX-01")
    for node, want in (({**KVM_NODE, "id": "kvm:kvm-nope:AT-FR-XX-01"}, "not a KVM workflow"),
                       ({**KVM_NODE, "level": "COMPOSED"}, "level REAL"),
                       ({**KVM_NODE, "reason": ""}, "reason"),
                       ({**KVM_NODE, "id": "kvm:kvm-role-sandbox:AT-FR-XX-02"}, "the acceptance test's own id")):
        m = good_map()
        at = m["rows"][0]["acceptance_tests"][0]
        at["required_level"] = "REAL"
        at["nodes"].append(node)
        errs = M.validate_at(at, {"method": "Test", "pass_condition": at["pass_condition"]},
                             M.test_functions(repo.root), repo.root)
        assert any(want in e for e in errs), (node, errs)
    assert M.effective_level(CELL, "REAL", {}, repo.root, [], False)[0] != "REAL"
    assert M.effective_level(CELL, "REAL", {}, repo.root, [], True) == ("REAL", None)


def test_a_local_or_ci_record_never_executes_a_kvm_cell(repo):
    """Only an ingested KVM record executes a kvm: node: a LOCAL report or a CI shard naming it gives nothing."""
    role_map(repo)
    p = repo.root / EVD / "junit-local-kvm.xml"
    p.write_text(junit("tests.dev.test_x", BOTH).decode(), encoding="utf-8")
    d = json.loads((repo.root / EXEC).read_text())
    d["records"].append({"junit": f"{EVD}/kvm-1-kvm-role-sandbox.zip", "sha256": "0" * 64, "source": "KVM",
                         "ci_run": None, "commit": head(repo), "tree": tree(repo, head(repo)), "dirty": False,
                         "nodes": {CELL: "passed"}})            # a hand-written KVM record without its binding
    (repo.root / EXEC).write_text(json.dumps(d))
    blocked_on_kvm(repo.rows()["FR-XX-01"])
    _, problems, _ = RE.verify(repo.root, repo.root / EXEC)
    assert any("kvm-1-kvm-role-sandbox" in p for p in problems), problems
