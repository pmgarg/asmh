"""The path test's code host: GitHub as the stand-in tests/dev/fake_github.py answers for it, with the product's own Git history. Real here: the
issue intake, the acceptance through the API, the adapters, the policy's decision about every write, the intents and the merge through the pull
request. Simulated, by name: GitHub itself, its check runner and the persons on it (`persons`). It proves no acceptance of FR-IN-01 or FR-IN-02.

`RealHost` is the same with the real GitHub: a person writes the issue, GitHub runs the check, the code owner approves. It plays nobody: it says
what it waits for, and waits (tests/dev/path_on_github.py starts it)."""
from __future__ import annotations

import io
import json
import shutil
import time
import urllib.parse
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from asmh.api.api import HostConfig, IssueTrackerAdapter, RepositoryHostAdapter, RestClient, TrackerConfig, serve_in_thread
from asmh.api.integrations import shown_text
from asmh.api.cli import main as cli
from asmh.core.api import Outage, Unavailable, thaw
from asmh.policy.api import HumanToken
from asmh.sched.integration.githost import SourceTrack
from tests.dev import release_world as W
from tests.dev import test_integration_flow as IF
from tests.dev.fake_github import BOT, REPO, FakeGitHub
from tools.repository_host_check import RUNNER, Setup, connect

OWNERS_FILE = {".github/CODEOWNERS": "* @olivia\n"}
TITLE, BODY = IF.TRIAL_REQUEST["text"].split(". ", 1)
ISSUE, ISSUE_TEXT = 7, f"{TITLE}.\n\n{BODY}"          # what the tracker makes of its title and its text


class CodeHost:
    """One project's repository on GitHub, its issues, and the plane's adapters to both."""

    repository, login, check, issue = REPO, BOT, "tests", ISSUE
    git_token: Any = None
    intake = ""                                          # the commit of main at which the project was taken in: where its own history begins

    def __init__(self, at: Path):
        self.at = at
        self.connect()
        self.tracker: Any = None
        self.adapter: Any = None
        self.requests: dict[str, tuple[str, dict[str, Any]]] = {}

    def connect(self) -> None:
        self.gh = FakeGitHub(self.at / "github.git")
        self.client, self.git_url = RestClient(self.gh.url, lambda: "tok", timeout_s=20), str(self.gh.repo)

    # ------------------------------------------------------------------------------------------------ the issue
    def new_project(self, p: Any, proto: Any, runtime: Any, owners: Any = None, synthetic_admission: bool | None = None) -> None:
        """Instead of the trial's own ACCEPTED request: a marked issue is taken in by the tracker, and the project's owner accepts it with the
        CLI over the API, which starts the project (P01). `owners`, `synthetic_admission`: as the trial's own project (IF._new_trial_project).
        STAND-IN, always: the owner of the test plane gives the acceptance; real owners admit the data of the request it names by their signature."""
        from asmh.core.api import TRIAL_RUNNER
        from asmh.evals.api import protocol_digest
        admitted = owners is None if synthetic_admission is None else synthetic_admission
        people = [IF.OWNER["id"]] * (admitted or not owners) + [o for o in owners or () if o != IF.OWNER["id"]]
        p.eng.create("project", p.prj, project_id=p.prj, actor=TRIAL_RUNNER, idempotency_key="c", data=IF.k5_project(**{
            "project_id": p.prj, "request_accepted": False, "owner": "olivia", "risk_class": "LOW",
            "owners": [{"kind": "human", "id": o} for o in people], **IF.TRIAL_START,
            "budget": runtime.PROJECT_BUDGET if runtime else IF.PROJECT_BUDGET, **({"planning_budget": runtime.TASK_BUDGET} if runtime else {}),
            "evaluation": {"protocol_digest": protocol_digest(proto), "trial_id": "t1", "arm": "F", "slice": "SLICE-1"}}))
        self.track(p)
        self.written()
        taken = [x["request"] for x in self.tracker.work() if x["action"] == "REQUEST_RECORDED"]
        if len(taken) != 1:
            raise AssertionError(f"the marked issue became {len(taken)} requests")
        self.accept(p, taken[0])
        if admitted:
            IF.admit_synthetic(p.cp, p.prj, by=IF.OWNER)             # the owner's admission names the accepted request; no run starts before it
        self.keep(p, taken[0])
        if getattr(runtime, "real_model", None) is None and getattr(p, "requirement_review", None) is None:
            p.req.record_stakeholder_map(p.prj, IF.stakeholder_map(), recorded_by=IF.OWNER, use="DEVELOPMENT", idempotency_key=f"map-{p.prj}")

    def track(self, p: Any) -> None:
        self.tracker = IssueTrackerAdapter(TrackerConfig(tracker="github", project_key=self.repository, harness_login=self.login), self.client, engine=p.eng, project_id=p.prj)
        p.cp.compose_issue_tracker(p.prj, self.tracker)

    def keep(self, p: Any, request: str) -> None:
        data = thaw(p.proj("record:project_request", request).data)
        self.requests[p.prj], IF.REQUEST_TEXT[p.prj] = (request, data), data["text"]

    def again(self, p: Any) -> None:
        """The project goes on in another process: its issue and its accepted request are read from its records."""
        (taken,) = [r for r in p.listing("record:project_request") if (r.data["project_id"], r.data["status"]) == (p.prj, "ACCEPTED")]
        self.issue = int(taken.data["source"]["number"])
        self.track(p)
        self.keep(p, taken.entity_id)

    def written(self) -> None:
        """STAND-IN: a person writes the issue and marks it."""
        self.gh.issue(ISSUE, TITLE + ".", BODY)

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
        self.intake = W.git(repo, "rev-parse", "main")
        return repo

    def compose(self, p: Any) -> None:
        mirror = p.plane.integration.host
        config = HostConfig(host="github", repository=self.repository, release_branch="main", required_checks={self.check: "FUNCTIONALITY"},
                            ci_runner_identities=[RUNNER], harness_login=self.login, git_url=self.git_url)
        self.adapter = RepositoryHostAdapter(
            config, self.client, mirror=mirror, engine=p.eng, project_id=p.prj, git_token=self.git_token, poll_s=0, trusted_runners=lambda: [RUNNER],
            source=SourceTrack.for_host(mirror, p.eng, project_id=p.prj, repo=self.repository, protected={"main"}, clock=p.cp.clock.iso))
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

    # ------------------------------------------------------------------------------------------------ what the host says, for the path test
    def merged_by_review(self, number: int) -> bool:
        """The host merged this pull request, and a person had approved the commit it merged."""
        pull = self._read(f"pulls/{number}")
        sha = (pull.get("head") or {}).get("sha")
        return bool(pull.get("merged_at")) and any(
            r["state"] == "APPROVED" and r["commit_id"] == sha and r["user"]["login"] != self.login and r["user"].get("type") != "Bot"
            for r in self.client.listing(f"/repos/{self.repository}/pulls/{number}/reviews"))

    def main(self) -> str:
        return str(self.adapter._remote_head("main"))

    def comments(self) -> list[str]:
        return [str(c["body"]) for c in self.client.listing(f"/repos/{self.repository}/issues/{self.issue}/comments")]

    def _read(self, what: str) -> Any:
        got = self.client.get(f"/repos/{self.repository}/{what}")
        if got.status != 200:
            raise Unavailable(f"GitHub does not show {what}: {got.message}")
        return got.body

    def close(self) -> None:
        self.gh.close()


WAITS = frozenset({"HOST_CHECK_WAITING", "HOST_APPROVAL_MISSING", "HOST_UNREACHABLE"})


def _say(text: str) -> None:
    print(f"[{datetime.now():%H:%M:%S}] {text}", flush=True)


class RealHost(CodeHost):
    """The project's repository on the real GitHub. Nobody is played: each wait names the person or the runner, and what is to be done."""

    def __init__(self, at: Path, setup: Setup, *, say: Callable[[str], None] = _say, sleep: Callable[[float], None] = time.sleep):
        self.setup, self.say, self.sleep = setup, say, sleep
        self.repository, self.check = setup.repository, setup.check
        self._said: Any = None
        self._acted: Any = None
        super().__init__(at)

    def connect(self) -> None:
        c = connect(self.setup)
        self.login, self.client, self.git_token = c.login, c.client, c.tokens
        self.git_url = self.setup.git_url or f"https://github.com/{self.repository}.git"

    def _wait(self, ask: Callable[[], Any], what: str) -> Any:
        """`ask` until it gives something. An outage of the network is waited out like the rest."""
        end, told = time.monotonic() + self.setup.wait_s, time.monotonic()
        while True:
            try:
                if (got := ask()) is not None:
                    return got
            except (Outage, Unavailable) as e:
                self._tell(f"GitHub does not answer ({e.detail}). I try again")
            now = time.monotonic()
            if now > end:
                raise Unavailable(f"stopped waiting after {self.setup.wait_s / 3600:.1f} hours: {what}")
            if now - told > 900:
                told, self._said = now, None                                     # told again: the terminal may have scrolled away
            self.sleep(self.setup.pause_s)

    def _tell(self, text: str) -> None:
        if text != self._said:
            self._said = text
            self.say(text)

    # ------------------------------------------------------------------------------------------------ the issue
    def written(self) -> None:
        self.issue = self._wait(self._marked, "the marked issue")
        self.say(f"issue {self.issue} is there; the project starts with it")

    def _marked(self) -> int | None:
        rows = [i for i in self.client.listing(f"/repos/{self.repository}/issues", query={"state": "open", "labels": "asmh"}) if not i.get("pull_request")]
        mine = [i["number"] for i in rows if (shown_text(i["title"])[0], shown_text(i.get("body") or "")[0]) == (TITLE + ".", BODY)]
        others = sorted(i["number"] for i in rows if i["number"] not in mine)
        if others:
            self._tell(f"WAITING FOR YOU: this run takes one issue. Close {', '.join(f'https://github.com/{self.repository}/issues/{n}' for n in others)}, "
                       "or take the label asmh away" + ("" if mine else "; then I give you the link for the new one"))
        elif len(mine) > 1:
            self._tell(f"WAITING FOR YOU: the issues {', '.join(map(str, sorted(mine)))} are the same. Close all but one")
        elif not mine:
            q = urllib.parse.urlencode({"title": TITLE + ".", "body": BODY, "labels": "asmh"}, quote_via=urllib.parse.quote)
            self._tell("WAITING FOR YOU: open this link and press Create. Change nothing in the text, the scripted agents know only this one:\n"
                       f"  https://github.com/{self.repository}/issues/new?{q}")
        else:
            return int(mine[0])
        return None

    # ------------------------------------------------------------------------------------------------ the repository
    def owned(self, repo: Path) -> Path:
        """The product begins on what the real main has now. That history is not the harness's: nothing in it is changed."""
        W.git(repo, "fetch", "-q", "--no-tags", self.git_url, "+refs/heads/main:refs/heads/main")
        self.intake = W.git(repo, "rev-parse", "main")
        return repo

    # ------------------------------------------------------------------------------------------------ the check and the code owner
    def persons(self, _pid: str) -> list[str]:
        """Nobody is played here: while an open pull request waits for GitHub's check or for the code owner, the plane has nothing to do, and this
        turn lasts until one of them has answered."""
        def look() -> list[str] | None:
            now = self._open_pulls()
            waiting = {t for t, (_n, why) in now.items() if why and {r.code for r in why} <= WAITS}
            act = {t: sorted({r.code for r in why}) for t, (_n, why) in now.items() if t not in waiting}
            news, self._acted = bool(act) and act != self._acted, act
            if news or not waiting:
                for n, why in (now[t] for t in act):
                    for r in why:
                        self._tell(f"pull request {n}: {r}")
                return [f"pull request {now[t][0]}: {', '.join(c) or 'nothing speaks against it'}" for t, c in act.items()]
            n, why = min(now[t] for t in waiting)                                # one at a time: a merge of one makes the other's approval stale
            codes = {r.code for r in why}
            if "HOST_UNREACHABLE" in codes:
                self._tell(f"GitHub does not answer about pull request {n}. I try again")
            elif "HOST_CHECK_WAITING" in codes:
                self._tell(f"waiting for GitHub: the check {self.check} of pull request {n} is running. You have nothing to do")
            else:
                self._tell(f"WAITING FOR YOU: approve pull request {n} (Review changes, Approve). Do not press Merge:\n"
                           f"  https://github.com/{self.repository}/pull/{n}/files")
            return None
        return list(self._wait(look, "the check or the approval of a pull request"))

    def _open_pulls(self) -> dict[str, tuple[int, list[Any]]]:
        """{task: (number, what speaks against its merge)} of this project's own open pull requests."""
        a = self.adapter
        with a.engine.store.read() as u:
            rows = [thaw(p.data) for p in u.projections.list("record:pull_request") if p.data.get("project_id") == a.project_id]
        out = {}
        for r in rows:
            if r.get("number") and not r.get("merge_commit"):
                why = a.review(r["task"], r["candidate"], a.mirror.head("main"), fresh=True)
                if not any(x.code == "HOST_PR_CLOSED" for x in why):
                    out[r["task"]] = (int(r["number"]), why)
        return out

    def close(self) -> None:
        pass


__all__ = ["CodeHost", "ISSUE", "ISSUE_TEXT", "OWNERS_FILE", "RealHost"]
