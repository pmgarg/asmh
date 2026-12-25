"""A stand-in for the GitHub REST API that tools/requirement_execution.py reads (CP24: CI execution evidence).

Production fetches with `gh api PATH` (requirement_execution.gh_api); tests inject an instance of FakeGitHub as the
`fetch` argument instead. Nothing in production knows about it. The fake answers exactly the five paths ingest-ci and
verify-ci read, with the field shapes of the real API (checked against run 50451566992 of pmgarg/asmh):

  repos/pmgarg/asmh/actions/runs/{run}                          run (repository, head_repository, path, head_sha, ...)
  repos/pmgarg/asmh/actions/runs/{run}/attempts/{a}/jobs?per_page=100   {"jobs": [...]}
  repos/pmgarg/asmh/actions/runs/{run}/artifacts?per_page=100           {"artifacts": [...]}
  repos/pmgarg/asmh/actions/artifacts/{id}                      artifact (name, digest "sha256:<zip sha256>", ...)
  repos/pmgarg/asmh/actions/artifacts/{id}/zip                  the artifact zip (upload-artifact v4: one member)

CP26 (CP25-05, the candidate's full attempt history) adds the inventory routes, shaped like run 50614928936 (two
attempts: shard 0 failed in attempt 1 and was re-run; attempt 2 lists the successful jobs of attempt 1 again under new
job ids with their original timestamps):

  repos/pmgarg/asmh/actions/workflows/{file}/runs?head_sha={sha}&per_page=100  {"total_count", "workflow_runs"}
  repos/pmgarg/asmh/actions/runs/{run}/attempts/{a}               the run as of attempt a
  repos/pmgarg/asmh/actions/jobs/{job}/logs                       the job's log (text)
"""
from __future__ import annotations

import hashlib
import io
import json
import zipfile

REPO = "pmgarg/asmh"
REPO_ID = 1492097193


def zip_of(member: str, data: bytes) -> bytes:
    """The artifact GitHub serves for a report: the same report gives the same bytes. The member carries a fixed
    timestamp (writestr with a bare name stamps the current time at 2 s resolution, so two uploads of one report
    straddling an even second differed: CI 51800779707 shard 15, test_attempt_inventory_older_copy)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(zipfile.ZipInfo(member, date_time=(2026, 12, 20, 10, 0, 0)), data, compress_type=zipfile.ZIP_DEFLATED)
    return buf.getvalue()


class FakeGitHub:
    def __init__(self):
        self.runs: dict[int, dict] = {}
        self.jobs: dict[tuple[int, int], list[dict]] = {}
        self.artifacts: dict[int, dict] = {}
        self.zips: dict[int, bytes] = {}
        self.calls: list[str] = []
        self._next = 17000000000
        self.logs: dict[int, bytes] = {}
        self.attempt_conclusions: dict[tuple[int, int], str] = {}
        self.listing_extra: list[dict] = []          # runs an (altered) inventory answer adds
        self.listing_total: int | None = None        # total_count an (incomplete) inventory answer reports
        self.listing_hidden: set[int] = set()        # runs an (incomplete) inventory answer leaves out
        self._clock = 0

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
        self.attempt_conclusions[(run_id, attempt)] = conclusion
        return self.runs[run_id]

    def _ts(self) -> str:
        self._clock += 60
        return f"2026-12-20T{10 + self._clock // 3600:02d}:{self._clock // 60 % 60:02d}:{self._clock % 60:02d}Z"

    def add_attempt(self, run_id: int, conclusion: str = "success") -> int:
        """Re-run the failed jobs: a new attempt that lists every successful job of the previous one again (new id,
        same name, timestamps and conclusion), as GitHub does; add_shard then adds the re-run shard jobs."""
        run = self.runs[run_id]
        prev = run["run_attempt"]
        run["run_attempt"] = prev + 1
        self.attempt_conclusions[(run_id, prev + 1)] = conclusion
        run["conclusion"] = conclusion
        carried = []
        for j in self.jobs.get((run_id, prev), []):
            if j["conclusion"] == "success":
                self._next += 1
                carried.append({**j, "id": self._next, "run_attempt": prev + 1})
        self.jobs[(run_id, prev + 1)] = carried
        return prev + 1

    def add_shard(self, run_id: int, shard: int, xml: bytes, conclusion: str = "success", member: str | None = None,
                  digest: str | None = None, zip_bytes: bytes | None = None, expired: bool = False,
                  log: str = "") -> int:
        run = self.runs[run_id]
        self._next += 1
        self.jobs[(run_id, run["run_attempt"])].append({
            "id": self._next, "run_id": run_id, "run_attempt": run["run_attempt"], "head_sha": run["head_sha"],
            "name": f"python-shard ({shard}) [push]", "status": "completed", "conclusion": conclusion,
            "started_at": self._ts(), "completed_at": self._ts()})
        self.logs[self._next] = log.encode()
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
        query = dict(q.split("=", 1) for q in (path.split("?", 1)[1].split("&") if "?" in path else []) if "=" in q)
        if rest[0] == "workflows" and len(rest) == 3 and rest[2] == "runs":
            # any workflow file's runs (CP26: the KVM workflows have attempt inventories too)
            listed = [r for r in self.runs.values() if r["head_sha"] == query.get("head_sha")
                      and r["path"] == f".github/workflows/{rest[1]}" and r["id"] not in self.listing_hidden] \
                + list(self.listing_extra)
            return json.dumps({"total_count": len(listed) if self.listing_total is None else self.listing_total,
                               "workflow_runs": listed}).encode()
        if rest[0] == "jobs" and len(rest) == 3 and rest[2] == "logs":
            if int(rest[1]) not in self.logs:
                raise LookupError(f"fake GitHub: 404 {path}")
            return self.logs[int(rest[1])]
        if rest[0] == "runs":
            run = self.runs.get(int(rest[1]))
            if run is None:
                raise LookupError(f"fake GitHub: 404 {path}")
            if len(rest) == 2:
                return json.dumps(run).encode()
            if rest[2] == "attempts" and len(rest) == 4:
                a = int(rest[3])
                if not 1 <= a <= run["run_attempt"]:
                    raise LookupError(f"fake GitHub: 404 {path}")
                return json.dumps({**run, "run_attempt": a,
                                   "conclusion": self.attempt_conclusions.get((run["id"], a), run["conclusion"])}).encode()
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
