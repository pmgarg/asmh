"""A stand-in for the GitHub REST API that tools/requirement_execution.py reads (CP24: CI execution evidence).

Production fetches with `gh api PATH` (requirement_execution.gh_api); tests inject an instance of FakeGitHub as the
`fetch` argument instead. Nothing in production knows about it. The fake answers exactly the five paths ingest-ci and
verify-ci read, with the field shapes of the real API (checked against run 50451566992 of pmgarg/asmh):

  repos/pmgarg/asmh/actions/runs/{run}                          run (repository, head_repository, path, head_sha, ...)
  repos/pmgarg/asmh/actions/runs/{run}/attempts/{a}/jobs?per_page=100   {"jobs": [...]}
  repos/pmgarg/asmh/actions/runs/{run}/artifacts?per_page=100           {"artifacts": [...]}
  repos/pmgarg/asmh/actions/artifacts/{id}                      artifact (name, digest "sha256:<zip sha256>", ...)
  repos/pmgarg/asmh/actions/artifacts/{id}/zip                  the artifact zip (upload-artifact v4: one member)
"""
from __future__ import annotations

import hashlib
import io
import json
import zipfile

REPO = "pmgarg/asmh"
REPO_ID = 1492097193


def zip_of(member: str, data: bytes) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(member, data)
    return buf.getvalue()


class FakeGitHub:
    def __init__(self):
        self.runs: dict[int, dict] = {}
        self.jobs: dict[tuple[int, int], list[dict]] = {}
        self.artifacts: dict[int, dict] = {}
        self.zips: dict[int, bytes] = {}
        self.calls: list[str] = []
        self._next = 17000000000

    def add_run(self, run_id: int, head_sha: str, attempt: int = 1, repository: str = REPO,
                head_repository: str | None = None, path: str = ".github/workflows/ci.yml", status: str = "completed",
                conclusion: str = "success", event: str = "push") -> dict:
        self.runs[run_id] = {
            "id": run_id, "run_attempt": attempt, "head_sha": head_sha, "path": path, "name": "ci", "status": status,
            "conclusion": conclusion, "event": event,
            "repository": {"id": REPO_ID if repository == REPO else 1, "full_name": repository},
            "head_repository": {"id": REPO_ID if (head_repository or repository) == REPO else 2,
                                "full_name": head_repository or repository}}
        self.jobs.setdefault((run_id, attempt), [])
        return self.runs[run_id]

    def add_shard(self, run_id: int, shard: int, xml: bytes, conclusion: str = "success", member: str | None = None,
                  digest: str | None = None, zip_bytes: bytes | None = None, expired: bool = False) -> int:
        run = self.runs[run_id]
        self._next += 1
        self.jobs[(run_id, run["run_attempt"])].append({
            "id": self._next, "run_id": run_id, "run_attempt": run["run_attempt"], "head_sha": run["head_sha"],
            "name": f"python-shard ({shard}) [push]", "status": "completed", "conclusion": conclusion})
        self._next += 1
        aid = self._next
        z = zip_bytes if zip_bytes is not None else zip_of(member or f"test-results-{shard}.xml", xml)
        self.zips[aid] = z
        self.artifacts[aid] = {
            "id": aid, "name": f"test-results-{shard}", "size_in_bytes": len(z), "expired": expired,
            "digest": digest or "sha256:" + hashlib.sha256(z).hexdigest(),
            "workflow_run": {"id": run_id, "head_sha": run["head_sha"], "repository_id": run["repository"]["id"],
                             "head_repository_id": run["head_repository"]["id"]}}
        return aid

    def __call__(self, path: str) -> bytes:
        self.calls.append(path)
        parts = path.split("?", 1)[0].split("/")
        if parts[:4] != ["repos", "pmgarg", "asmh", "actions"]:
            raise LookupError(f"fake GitHub: no route {path}")
        rest = parts[4:]
        if rest[0] == "runs":
            run = self.runs.get(int(rest[1]))
            if run is None:
                raise LookupError(f"fake GitHub: 404 {path}")
            if len(rest) == 2:
                return json.dumps(run).encode()
            if rest[2] == "attempts" and rest[4] == "jobs":
                return json.dumps({"jobs": self.jobs.get((run["id"], int(rest[3])), [])}).encode()
            if rest[2] == "artifacts":
                return json.dumps({"artifacts": [a for a in self.artifacts.values()
                                                 if a["workflow_run"]["id"] == run["id"]]}).encode()
        if rest[0] == "artifacts":
            a = self.artifacts.get(int(rest[1]))
            if a is None:
                raise LookupError(f"fake GitHub: 404 {path}")
            if len(rest) == 2:
                return json.dumps(a).encode()
            if rest[2] == "zip":
                return self.zips[a["id"]]
        raise LookupError(f"fake GitHub: no route {path}")
