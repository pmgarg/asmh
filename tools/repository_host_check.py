"""The connection of the harness's GitHub App to the test repository, tried on the real host by the owner (S3.1.1, S3.1.2; FR-IN-01, FR-IN-02).

Runs on the computer that holds the App's key. Five steps, each safe to repeat:

  check     reads only: the App, its permissions, where it is installed, the branch protection, the code owners
  propose   pushes a branch with one test file, opens its pull request as the App, waits for the required check, and shows that the
            host refuses a merge that nobody approved
  merge     merges it once the code owner has approved it on GitHub, never before
  issue N   takes issue N in as a request and says so in a comment
  intake    reads only: which commits of main could start a new product, and the question that the owner would get (CR-0151). It asks nobody

What it shows: the adapter works with the real host, and the host's rules hold. What it does not show: AT-FR-IN-01 and AT-FR-IN-02 ask for the
harness's own changes, built and verified on the plane. Here no plane, policy engine or verification takes part: the person who starts a step
decides it, and the pull request says that it is a connection check.

The key is read by path, at each use, and is never copied, printed or sent. The state (a copy of the repository, a small database) is in --state.
"""
from __future__ import annotations

import argparse
import os
import ssl
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from asmh.api.api import AppTokens, HostConfig, IssueTrackerAdapter, RepositoryHostAdapter, RestClient, TrackerConfig  # noqa: E402
from asmh.core.api import AsmhError, SqliteStateStore, ValidationError, new_id, record_digest  # noqa: E402
from asmh.core.transitions import TransitionEngine  # noqa: E402
from asmh.sched.integration import intake  # noqa: E402
from asmh.sched.integration.githost import SourceTrack, init_bare  # noqa: E402

API = "https://api.github.com"
RUNNER = "app:github-actions"
WANTED = {"contents": "write", "pull_requests": "write", "issues": "write", "administration": "read", "checks": "read",
          "statuses": "read", "actions": "read", "metadata": "read"}
FILE = "tests/test_code_owners.py"
TEXT = '''"""Every file of this repository has an owner who approves its changes."""
from pathlib import Path


def test_everything_has_an_owner():
    rules = [x.split() for x in Path(".github/CODEOWNERS").read_text().splitlines() if x.strip() and not x.startswith("#")]
    assert any(r[0] == "*" and len(r) > 1 and r[1].startswith("@") for r in rules)
'''


class ReadsOnly(RestClient):
    """The step `intake` changes nothing on GitHub: its client sends no request but GET (the App's token itself comes from AppTokens)."""

    def request(self, method: str, path: str, body: Any = None, **kw: Any) -> Any:
        if method != "GET":
            raise ValidationError(f"the step intake only reads: {method} {path} is refused")
        return super().request(method, path, body, **kw)


class ConnectionCheck(RepositoryHostAdapter):
    def _body(self, task_id: str, candidate: str, commit: str, reqs: Any, evs: Any, issue: Any) -> str:
        return (f"Connection check `{task_id}` at commit `{candidate}`: the harness's App opens a pull request, the code owner approves it, the App "
                "merges it.\n\nThis is no change of the product, and the harness did not verify it. It adds one small test.")


@dataclass
class Setup:
    repository: str
    app_id: str
    key: Path
    state: Path
    check: str = "product-tests"
    never: tuple[str, ...] = ()
    api: str = API
    git_url: str = ""
    wait_s: float = 600.0
    pause_s: float = 10.0


@dataclass
class Connection:
    """The App as GitHub knows it, and the client that speaks for its installation on one repository."""
    app: RestClient
    login: str
    installation: Mapping[str, Any]
    tokens: AppTokens
    client: RestClient


def connect(s: Setup) -> Connection:
    # before the installation is known only the App itself can speak: AppTokens' own signature
    app = RestClient(s.api, AppTokens(s.api, app_id=s.app_id, installation_id="0", repository=s.repository, key_file=s.key, clock=time.time)._jwt)
    me = app.get("/app")
    if me.status != 200:
        raise ValidationError(f"GitHub does not know this App with this key: {me.message}")
    at = app.get(f"/repos/{s.repository}/installation")
    if at.status != 200:
        raise ValidationError(f"the App is not installed on {s.repository}: {at.message}")
    tokens = AppTokens(s.api, app_id=s.app_id, installation_id=str(at.body["id"]), repository=s.repository, key_file=s.key, clock=time.time)
    return Connection(app, f"{me.body['slug']}[bot]", at.body, tokens, RestClient(s.api, tokens))


class Check:
    message = "Connection check: a test that every file has an owner\n"
    then = "Then run the step `merge`"

    def __init__(self, s: Setup, say: Callable[[str], None] = print) -> None:
        self.s, self.say = s, say
        s.state.mkdir(mode=0o700, parents=True, exist_ok=True)
        if s.state.stat().st_mode & 0o077:
            raise ValidationError(f"{s.state} is open to other users: chmod 700")
        c = connect(s)
        self.app, self.login, self.installation, self.client, tokens = c.app, c.login, c.installation, c.client, c.tokens
        self.store = SqliteStateStore(s.state / "state.db")
        engine = TransitionEngine(self.store, guards={}, effects={})
        ids = s.state / "ids"
        if not ids.exists():
            ids.write_text(f"{new_id('prj')} {new_id('tsk')}\n")
        self.project, self.task = ids.read_text().split()
        mirror = init_bare(s.state / "mirror.git")
        self.host = ConnectionCheck(
            HostConfig(host="github", repository=s.repository, release_branch="main", required_checks={s.check: "FUNCTIONALITY"},
                       ci_runner_identities=[RUNNER], harness_login=self.login, git_url=s.git_url), self.client, mirror=mirror,
            source=SourceTrack.for_host(mirror, engine, project_id=self.project, repo=s.repository, protected={"main"},
                                        clock=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")),
            engine=engine, project_id=self.project, git_token=tokens, poll_s=0, trusted_runners=lambda: [RUNNER],
            authorise=lambda *_a: None)                     # the person who started this step decided it (module doc)
        self.tracker = IssueTrackerAdapter(TrackerConfig(tracker="github", project_key=s.repository, harness_login=self.login), self.client,
                                           engine=engine, project_id=self.project)

    def close(self) -> None:
        self.store.close()

    # ------------------------------------------------------------------ steps
    def check(self) -> bool:
        have = dict(self.installation.get("permissions") or {})
        rank = {None: 0, "read": 1, "write": 2, "admin": 3}
        bad = [f"permission {k}: {have.get(k) or 'none'}, wanted {v}" for k, v in WANTED.items() if rank.get(have.get(k), 9) < rank[v]]
        bad += [f"permission {k}: {v} is more than wanted ({WANTED.get(k, 'none')})" for k, v in sorted(have.items())
                if rank.get(v, 9) > rank[WANTED.get(k)]]
        if self.installation.get("repository_selection") != "selected":
            bad.append("the App is installed on all repositories, not on selected ones")
        for repo in self.s.never:
            got = self.app.get(f"/repos/{repo}/installation")
            if got.status != 404:
                bad.append(f"the App must not be installed on {repo} (GitHub says {got.message})")
        bad += [f"branch protection: {p}" for p in self.host.branch_protection("main")["problems"]]
        self.host.adopt()
        self.host.refresh()
        owners = self.host.code_owners(self.host.mirror.head("main"), ["README.md"])["README.md"]
        if not owners:
            bad.append("the code owners file names nobody for README.md")
        self.say(f"App {self.login} on {self.s.repository}; code owners: {', '.join(owners) or 'nobody'}")
        for b in bad:
            self.say(f"NOT RIGHT: {b}")
        self.say("check: " + ("all as wanted" if not bad else f"{len(bad)} to correct"))
        return not bad

    def intake(self) -> bool:
        """The checks of a new product's start, on the real repository. True: main could start one now."""
        self.host.client = ReadsOnly(self.s.api, self.client._token)
        self.host.adopt()
        got = self.host.refresh()
        if got["action"] == "REWRITTEN":
            raise ValidationError(got["reason"])
        m = self.host.mirror
        head, fit = m.head("main"), []
        for c in m._git("rev-list", "--first-parent", "-n", "50", head).stdout.split():
            ok = intake.host_rules(m, c) is not None
            fit += [c] if ok else []
            self.say(f"{'could start' if ok else 'REFUSED    '} {c}{' (main now)' if c == head else ''}" + (
                "" if ok else f": holds {len(m.entries(c))} file(s), more or other ones than a code host's own"))
        self.say(f"protection of main: {'; '.join(self.host.branch_protection('main')['problems']) or 'complete'}")
        if not fit:
            self.say(f"intake: no commit of main can start a new product; {intake.OTHERWISE}")
            return False
        facts, against = intake.facts_of(self.host, m, fit[0], "main")
        self.say(f"the question about {fit[0][:12]}, which nobody is asked now:\n  {intake.question(facts) if facts else 'none'}")
        if facts:
            self.say(f"what a yes would bind: {intake.key_of(facts)}")
        for x in against:
            self.say(f"NOT NOW: {x}")
        self.say("intake: " + ("the owner would be asked this question" if not against else "nothing would start"))
        return not against

    def _candidate(self) -> tuple[str, str]:
        """(main, the commit on top of it that adds the test file): the same commit each time while main stays."""
        m = self.host.mirror
        self.host.adopt()
        got = self.host.refresh()
        if got["action"] == "REWRITTEN":
            raise ValidationError(got["reason"])
        main = m.head("main")
        with tempfile.TemporaryDirectory() as d:
            env = {"PATH": "/usr/bin:/bin:/usr/local/bin", "HOME": "/nonexistent", "GIT_CONFIG_NOSYSTEM": "1", "GIT_INDEX_FILE": f"{d}/index"}

            def git(*a: str, text: str | None = None) -> str:
                return subprocess.run(["git", "-C", str(m.repo), *a], env=env, input=text, capture_output=True, text=True, check=True,
                                      timeout=60).stdout.strip()
            git("read-tree", main)
            self._change(git)
            tree = git("write-tree")
        if tree == m.tree_of(main):
            raise ValidationError("main has this change already: it was done before")
        return main, m.commit_tree(tree, [main], self.message)

    def _change(self, git: Callable[..., str]) -> None:
        git("update-index", "--add", "--cacheinfo", f"100644,{git('hash-object', '-w', '--stdin', text=TEXT)},{FILE}")

    def _done(self) -> str | None:
        return self.host._record(self.task)[0].get("merge_commit")

    def propose(self) -> bool:
        if done := self._done():
            self.say(f"merged already as {done}")
            return True
        main, c = self._candidate()
        rec = self.host.deliver(self.task, c, requirement_ids=["FR-IN-01"], evidence_ids=["connection-check"])
        self.say(f"pull request opened by {self.login}: {rec['url']}")
        end = time.monotonic() + self.s.wait_s
        while (codes := self._codes(c, main)) and codes & {"HOST_CHECK_WAITING", "HOST_UNREACHABLE"} and time.monotonic() < end:
            time.sleep(self.s.pause_s)
        why = self.host.review(self.task, c, main, fresh=True)
        if not why:
            self.say("it is approved already: run the step `merge`")
            return True
        if {r.code for r in why} != {"HOST_APPROVAL_MISSING"}:
            for r in why:
                self.say(f"NOT RIGHT: {r.code}: {r}")
            return False
        self.say(f"the required check {self.s.check} passed; only the code owner's approval is missing")
        if not self._refused_without_approval(rec["number"], c):
            return False
        self.say(f"now approve it: {rec['url']}/files , Review changes, Approve. Do not press Merge. {self.then}")
        return True

    def _refused_without_approval(self, number: int, c: str) -> bool:
        got = self.client.request("PUT", f"/repos/{self.s.repository}/pulls/{number}/merge", {
            "sha": c, "merge_method": "merge", "commit_title": "Merged without an approval", "commit_message": "The branch protection did not hold."})
        if got.status == 200:
            self.say("NOT RIGHT: GitHub merged it without an approval: the branch protection does not hold")
            return False
        self.say(f"a merge without approval was tried, and GitHub refused it ({got.message})")
        return True

    def _codes(self, c: str, main: str) -> set[str]:
        return {r.code for r in self.host.review(self.task, c, main, fresh=True)}

    def merge(self) -> bool:
        if done := self._done():
            self.say(f"merged already as {done}")
            return True
        rec = self.host._record(self.task)[0]
        if not rec.get("number"):
            raise ValidationError("there is no pull request yet: run the step `propose` first")
        m = self.host.mirror
        main, c = m.head("main"), rec["commit"]             # not refreshed: a merge whose answer was lost is found from the main it was made on
        key = f"connection-check-{self.task}"
        intent = {"kind": "MERGE", "project_id": self.project, "idempotency_key": key, "params": {
            "task": self.task, "commit": c, "target_branch": "main", "target_revision": main, "tree": m.merge_tree(main, c).tree,
            "merge_request": self.task, "evidence": ["connection-check"]}}
        seen, said = self.host.observe(intent)
        if seen != "PRESENT":
            if why := self.host.review(self.task, c, main, fresh=True):
                for r in why:
                    self.say(f"not merged: {r}")
                return False
            said = self.host.perform(intent, idempotency_key=key)
        self.say(f"merged by {self.login} after the approval: https://github.com/{self.s.repository}/commit/{said['merge_commit']}")
        return True

    def issue(self, number: str) -> bool:
        got = self.tracker.import_issue(number)
        self.say(f"issue {got['number']} is request {got['request']} ({got['status']}): nobody accepted it, so nothing starts")
        for f in self.tracker.facts():
            if f["request"] != got["request"]:
                continue
            key = "connection-check-" + record_digest(f).split(":")[1][:24]
            intent = {"kind": "TICKET", "project_id": self.project, "idempotency_key": key, "params": self.tracker._params(f)}
            if self.tracker.observe(intent)[0] == "ABSENT":
                self.tracker.perform(intent, idempotency_key=key)
            seen = self.tracker.observe(intent)[0]
            self.say(f"comment on the issue: {seen}")
            if seen != "PRESENT":
                return False
        return True


def public_roots() -> None:
    if sys.platform == "darwin" and not os.environ.get("SSL_CERT_FILE") and not ssl.get_default_verify_paths().cafile \
            and Path("/etc/ssl/cert.pem").exists():
        os.environ["SSL_CERT_FILE"] = "/etc/ssl/cert.pem"      # macOS keeps its public roots there; a Python that is not Apple's may not look


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("step", choices=["check", "propose", "merge", "issue", "intake"])
    ap.add_argument("number", nargs="?", help="the issue's number, for the step issue")
    ap.add_argument("--repository", default="pmgarg/asmh-demo-product")
    ap.add_argument("--app-id", required=True)
    ap.add_argument("--key", type=Path, default=Path("~/.asmh-owner/asmh-demo-app.pem"))
    ap.add_argument("--state", type=Path, default=Path("~/.asmh-owner/connection-check"))
    ap.add_argument("--never", action="append", default=["pmgarg/asmh"], help="a repository on which the App must not be installed")
    a = ap.parse_args(argv)
    if (a.step == "issue") is not bool(a.number):
        ap.error("the step issue, and only it, needs the issue's number")
    public_roots()
    c = None
    try:
        c = Check(Setup(a.repository, a.app_id, a.key.expanduser(), a.state.expanduser(), never=tuple(a.never)))
        ok = c.issue(a.number) if a.step == "issue" else getattr(c, a.step)()
    except AsmhError as e:
        print(f"STOPPED: {e.detail}", file=sys.stderr)
        for r in (e.extensions or {}).get("issues") or ():
            print(f"  {r}", file=sys.stderr)
        return 2
    finally:
        if c is not None:
            c.close()
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
