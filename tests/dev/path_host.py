"""The path test's code host: GitHub as the stand-in tests/dev/fake_github.py answers for it, with the product's own Git history. Real here: the
issue intake, the acceptance through the API, the adapters, the policy's decision about every write, the intents and the merge through the pull
request. Simulated, by name: GitHub itself, its check runner and the persons on it (`Persons`). It proves no acceptance of FR-IN-01 or FR-IN-02."""
from __future__ import annotations

import io
import json
import shutil
from pathlib import Path
from typing import Any

from asmh.api.api import HostConfig, IssueTrackerAdapter, RepositoryHostAdapter, RestClient, TrackerConfig, serve_in_thread
from asmh.api.cli import main as cli
from asmh.policy.api import HumanToken
from asmh.sched.integration.githost import SourceTrack
from tests.dev import release_world as W
from tests.dev import test_integration_flow as IF
from tests.dev.fake_github import BOT, REPO, FakeGitHub

OWNERS_FILE = {".github/CODEOWNERS": "* @olivia\n"}
TITLE, BODY = IF.TRIAL_REQUEST["text"].split(". ", 1)
ISSUE, ISSUE_TEXT = 7, f"{TITLE}.\n\n{BODY}"          # what the tracker makes of its title and its text


class CodeHost:
    """One project's repository on GitHub, its issues, and the plane's adapters to both."""

    def __init__(self, at: Path):
        self.at = at
        self.gh = FakeGitHub(at / "github.git")
        self.client = RestClient(self.gh.url, lambda: "tok", timeout_s=20)
        self.tracker: Any = None
        self.adapter: Any = None
        self.requests: dict[str, tuple[str, dict[str, Any]]] = {}

    # ------------------------------------------------------------------------------------------------ the issue
    def new_project(self, p: Any, proto: Any, runtime: Any, **_kw: Any) -> None:
        """Instead of the trial's own ACCEPTED request: a marked issue is taken in by the tracker, and the project's owner accepts it with the
        CLI over the API, which starts the project (P01)."""
        from asmh.core.api import TRIAL_RUNNER, thaw
        from asmh.evals.api import protocol_digest
        p.eng.create("project", p.prj, project_id=p.prj, actor=TRIAL_RUNNER, idempotency_key="c", data=IF.k5_project(**{
            "project_id": p.prj, "request_accepted": False, "owner": "olivia", "risk_class": "LOW", "owners": [dict(IF.OWNER)], **IF.TRIAL_START,
            "budget": runtime.PROJECT_BUDGET if runtime else IF.PROJECT_BUDGET, **({"planning_budget": runtime.TASK_BUDGET} if runtime else {}),
            "evaluation": {"protocol_digest": protocol_digest(proto), "trial_id": "t1", "arm": "F", "slice": "SLICE-1"}}))
        self.tracker = IssueTrackerAdapter(TrackerConfig(tracker="github", project_key=REPO, harness_login=BOT), self.client, engine=p.eng, project_id=p.prj)
        p.cp.compose_issue_tracker(p.prj, self.tracker)
        self.gh.issue(ISSUE, TITLE + ".", BODY)
        taken = [x["request"] for x in self.tracker.work() if x["action"] == "REQUEST_RECORDED"]
        if len(taken) != 1:
            raise AssertionError(f"the marked issue became {len(taken)} requests")
        self.accept(p, taken[0])
        IF.admit_synthetic(p.cp, p.prj, by=IF.OWNER)                 # the owner's admission names the accepted request; no run starts before it
        data = thaw(p.proj("record:project_request", taken[0]).data)
        self.requests[p.prj], IF.REQUEST_TEXT[p.prj] = (taken[0], data), data["text"]
        p.req.record_stakeholder_map(p.prj, IF.stakeholder_map(), recorded_by=IF.OWNER, use="DEVELOPMENT", idempotency_key=f"map-{p.prj}")

    def accept(self, p: Any, request: str) -> None:
        srv, url = serve_in_thread(p.cp.api(verify_token={"t-owner": HumanToken("olivia", project_roles={p.prj: frozenset({"owner"})})}.get))
        try:
            out = io.StringIO()
            if cli(["--url", url, "--token", "t-owner", "requests", "accept", p.prj, request, "--body", "{}"], out=out) != 0:
                raise AssertionError(f"the owner's acceptance was refused: {out.getvalue()[:900]}")
            if json.loads(out.getvalue())["lifecycle_state"] != "DISCOVERY":
                raise AssertionError(out.getvalue()[:900])
        finally:
            srv.shutdown()
            srv.server_close()

    # ------------------------------------------------------------------------------------------------ the repository
    def owned(self, repo: Path) -> Path:
        """The product's repository begins with the file that says who approves its changes; GitHub has the same history."""
        seed = repo.parent / "owned"
        W.git(repo.parent, "clone", "-q", str(repo), str(seed))
        for name, text in OWNERS_FILE.items():
            (seed / name).parent.mkdir(parents=True, exist_ok=True)
            (seed / name).write_text(text)
        W.git(seed, "add", "-A")
        W.git(seed, "-c", "user.name=c", "-c", "user.email=c@x", "commit", "-q", "--amend", "-m", "intake")
        W.git(seed, "push", "-q", "-f", "origin", "HEAD:main")
        shutil.copytree(repo, self.at / "github.git")
        return repo

    def compose(self, p: Any) -> None:
        mirror = p.plane.integration.host
        config = HostConfig(host="github", repository=REPO, release_branch="main", required_checks={"tests": "FUNCTIONALITY"},
                            ci_runner_identities=["app:github-actions"], harness_login=BOT, git_url=str(self.gh.repo))
        self.adapter = RepositoryHostAdapter(
            config, self.client, mirror=mirror, engine=p.eng, project_id=p.prj, poll_s=0, trusted_runners=lambda: ["app:github-actions"],
            source=SourceTrack.for_host(mirror, p.eng, project_id=p.prj, repo=REPO, protected={"main"}, clock=p.cp.clock.iso))
        p.cp.compose_repository_host(p.prj, self.adapter)

    def persons(self, _pid: str) -> list[str]:
        """STAND-IN: GitHub's runner finishes the check of every open pull request, and the code owner approves the commit it passed on."""
        done = []
        for n, pull in self.gh.pulls.items():
            if pull["state"] != "open":
                continue
            sha = self.gh._pull(n)["head"]["sha"]
            if not any(r["head_sha"] == sha for r in self.gh.runs):
                self.gh.check(sha)
                done.append(f"check of {sha[:12]}")
            elif not any(r["commit_id"] == sha for r in self.gh.reviews.get(n, [])):
                self.gh.says(n, "olivia", sha=sha)
                done.append(f"approval of {sha[:12]}")
        return done

    def close(self) -> None:
        self.gh.close()


__all__ = ["CodeHost", "ISSUE", "ISSUE_TEXT", "OWNERS_FILE"]
