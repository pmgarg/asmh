"""A stand-in for the GitHub REST API answers that tools/requirement_execution.py ingest-kvm / verify-ci read for a
KVM workflow run (CP25-06). Production fetches with `gh api PATH`; tests pass an instance as the `fetch` argument.

The field shapes are those of the real API for the green KVM runs of pmgarg/asmh (checked 2026-12-20 against runs
50625679486 kvm-eval-trial, 50625679466 kvm-verify-executor, 50613184953 kvm-role-sandbox and job 156212961178):
the run (id, name, path, head_sha, head_branch, event, status, conclusion, run_attempt, repository, head_repository),
the attempt's jobs (id, run_id, run_attempt, head_sha, name, status, conclusion, labels, runner_id, runner_name,
runner_group_id, runner_group_name, workflow_name), the run's artifacts and one artifact (id, name, size_in_bytes,
expired, digest "sha256:<zip sha256>", workflow_run {id, repository_id, head_repository_id, head_branch, head_sha}).
Those real runs upload NO artifact (total_count 0): the artifact served here is the one the protected workflow patch
/mnt/project-files/sdlc-harness/impl/phase1-ws-a/cp26/cp26-kvm-evidence-upload.patch makes them upload
(kvm-results-<workflow>: provenance.json plus the workflow's own reports)."""
from __future__ import annotations

import hashlib
import io
import json
import xml.etree.ElementTree as ET
import zipfile

from tests.dev.cp24_ci_fake import REPO, FakeGitHub

KVM_LABELS = ["self-hosted", "linux", "kvm", "asmh-free"]
JOBS = {"kvm-eval-trial": "eval-trial", "kvm-verify-executor": "verify-executor", "kvm-role-sandbox": "role-sandbox"}


def zip_members(members: dict[str, bytes]) -> bytes:
    """The same members give the same artifact bytes (fixed member timestamps; see cp24_ci_fake.zip_of)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in members.items():
            z.writestr(zipfile.ZipInfo(name, date_time=(2026, 12, 20, 10, 0, 0)), data, compress_type=zipfile.ZIP_DEFLATED)
    return buf.getvalue()


def provenance(commit: str, tree: str, run_id: int, attempt: int = 1, workflow: str = "kvm-role-sandbox",
               **over) -> bytes:
    """provenance.json as `requirement_execution.py provenance` writes it in the workflow (before the tests run)."""
    d = {"asmh.commit": commit, "asmh.tree": tree, "asmh.dirty": "false", "asmh.github_run_id": str(run_id),
         "asmh.github_run_attempt": str(attempt), "asmh.github_sha": commit, "asmh.github_repository": REPO,
         "asmh.github_workflow": workflow}
    d.update(over)
    return json.dumps(d, indent=1).encode()


def role_summary(commit: str, ats: dict[str, str], scope: str = "all Z4 roles, agent VM and signer deployment",
                 verdict: str = "PASS") -> bytes:
    """tools/role_sandbox.py summary.json (the fields the ingestion reads)."""
    return json.dumps({"commit": commit, "verdict": verdict, "failed_roles": [], "acceptance_tests_scope": scope,
                       "roles": {"agent": {"verdict": "PASS", "boots": 3, "cells_checked": 41}},
                       "acceptance_tests": {at: {"text": "x", "verdict": v, "clauses": {
                           "clause": {"verdict": v, "cells": 4, "passed": 4 if v == "PASS" else 3}}}
                           for at, v in ats.items()}}, indent=1, sort_keys=True).encode()


def selftest(cells: dict[str, bool]) -> bytes:
    ok = all(cells.values())
    return json.dumps({"verdict": "MICROVM_VERIFICATION_EXECUTOR_OK" if ok else "FAIL", "identity": {"rootfs": "r"},
                       "cells": {k: {"ok": v, "detail": "d"} for k, v in cells.items()}}, sort_keys=True).encode()


def eval_trial_report(commit: str, verdict: str = "KVM_EVAL_TRIAL_MICROVM_OK") -> bytes:
    return json.dumps({"format": "asmh-kvm-eval-trial/1", "commit": commit, "outcome": "DONE",
                       "verdict": verdict}, sort_keys=True).encode()


def junit(module: str, outcomes: dict[str, str], hits: dict[str, dict] | None = None) -> bytes:
    """A pytest JUnit report (pytest --junitxml) of the functions of `module` (e.g. tests.dev.kvm_x); with `hits`, each
    named testcase carries its scenario-hit record, as the recorder plugin (tests/dev/scenario_hits.py) writes it."""
    root = ET.Element("testsuites")
    suite = ET.SubElement(root, "testsuite", name="pytest", tests=str(len(outcomes)))
    for fn, out in outcomes.items():
        tc = ET.SubElement(suite, "testcase", classname=module, name=fn, time="12.5")
        if hits and fn in hits:
            ET.SubElement(ET.SubElement(tc, "properties"), "property", name="asmh.scenario_hits",
                          value=json.dumps(hits[fn], sort_keys=True))
        if out == "failed":
            ET.SubElement(tc, "failure", message="boom")
        elif out == "skipped":
            ET.SubElement(tc, "skipped", message="skip")
    return ET.tostring(root, encoding="utf-8", xml_declaration=True)


class FakeKVMGitHub(FakeGitHub):
    def add_kvm_run(self, run_id: int, head_sha: str, workflow: str = "kvm-role-sandbox", attempt: int = 1,
                    repository: str = REPO, head_repository: str | None = None, path: str | None = None,
                    event: str = "workflow_dispatch", conclusion: str = "success", status: str = "completed",
                    labels: list[str] | None = None, runner_name: str = "pmgarg",
                    runner_group_name: str = "Default", job_name: str | None = None) -> dict:
        run = self.add_run(run_id, head_sha, attempt=attempt, repository=repository, head_repository=head_repository,
                           path=path or f".github/workflows/{workflow}.yml", status=status, conclusion=conclusion,
                           event=event)
        run.update(name=workflow, head_branch="phase1/ws-exit-integration", workflow_id=211000000 + len(workflow),
                   run_number=88, display_title="candidate")
        self._next += 1
        self.jobs[(run_id, attempt)].append({
            "id": self._next, "run_id": run_id, "run_attempt": attempt, "head_sha": head_sha,
            "name": job_name or JOBS.get(workflow, workflow), "status": status, "conclusion": conclusion,
            "started_at": self._ts(), "completed_at": self._ts(),
            "labels": list(KVM_LABELS if labels is None else labels), "runner_id": 22, "runner_name": runner_name,
            "runner_group_id": 1 if runner_group_name == "Default" else 0, "runner_group_name": runner_group_name,
            "workflow_name": workflow})
        return run

    def add_kvm_artifact(self, run_id: int, members: dict[str, bytes] | None, name: str | None = None,
                         digest: str | None = None, zip_bytes: bytes | None = None, expired: bool = False,
                         artifact_run_id: int | None = None, artifact_head_sha: str | None = None) -> int:
        run = self.runs[run_id]
        self._next += 1
        aid = self._next
        z = zip_bytes if zip_bytes is not None else zip_members(members or {})
        self.zips[aid] = z
        wr_run = self.runs.get(artifact_run_id or run_id, run)
        self.artifacts[aid] = {
            "id": aid, "node_id": "MDg6QXJ0aWZhY3Q", "name": name or f"kvm-results-{run['name']}",
            "size_in_bytes": len(z), "expired": expired, "digest": digest or "sha256:" + hashlib.sha256(z).hexdigest(),
            "url": f"https://api.github.com/repos/{REPO}/actions/artifacts/{aid}",
            "archive_download_url": f"https://api.github.com/repos/{REPO}/actions/artifacts/{aid}/zip",
            "created_at": "2026-12-20T09:00:00Z",
            "workflow_run": {"id": artifact_run_id or run_id, "repository_id": wr_run["repository"]["id"],
                             "head_repository_id": wr_run["head_repository"]["id"],
                             "head_branch": "phase1/ws-exit-integration",
                             "head_sha": artifact_head_sha or wr_run["head_sha"]}}
        self.listed[aid] = run_id               # the run whose artifact list shows it (a foreign artifact can be)
        return aid

    listed: dict[int, int]

    def __init__(self):
        super().__init__()
        self.listed = {}

    def __call__(self, path: str) -> bytes:
        parts = path.split("?", 1)[0].split("/")
        if parts[4:5] == ["runs"] and parts[6:7] == ["artifacts"]:
            self.calls.append(path)
            rid = int(parts[5])
            if rid not in self.runs:
                raise LookupError(f"fake GitHub: 404 {path}")
            arts = [a for aid, a in self.artifacts.items() if self.listed.get(aid, a["workflow_run"]["id"]) == rid]
            return json.dumps({"total_count": len(arts), "artifacts": arts}).encode()
        return super().__call__(path)
