"""One file for the test repository that the harness itself may never bring there: the workflow of the path run. Started by the owner, by hand.

Runs on the computer that holds the App's key. The adapter refuses every candidate that changes the host's own automation, and that stays so.
Here a person brings the change: the App pushes a branch that adds or replaces exactly this one file and opens the pull request, so that the code
owner is neither its author nor the last who pushed, and their approval counts. The code owner reads it, approves it and merges it on GitHub. This
program merges nothing.

It needs the App's right "Workflows: write" for as long as it runs. Take the right away afterwards: `repository_host_check.py check` names it as
more than wanted until then, and the path run does not start.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from asmh.core.api import AsmhError, Conflict, ValidationError  # noqa: E402
from tools.repository_host_check import Check, Setup, public_roots  # noqa: E402

FILE = ".github/workflows/path-run.yml"
SOURCE = ROOT / "candidates/phase3/demo-repository/github/workflows/path-run.yml"
BRANCH = "owner/path-run"
TITLE = "The run of the whole path, started by hand and approved for each run"
BODY = (f"Adds one file, `{FILE}`. It runs only when a person starts it. The job that uses the App's key runs only from main, and only after the "
        "code owner has approved that run.\n\nOpened by the harness's App at the owner's command. The harness did not verify it; the code owner reads "
        "it, approves it and merges it.")


class WorkflowFile(Check):
    message = TITLE + "\n"

    def _change(self, git: Callable[..., str]) -> None:
        git("update-index", "--add", "--cacheinfo", f"100644,{git('hash-object', '-w', '--stdin', text=SOURCE.read_text())},{FILE}")

    def propose(self) -> bool:
        if dict(self.installation.get("permissions") or {}).get("workflows") != "write":
            raise ValidationError("the App may not write workflows: give it the right Workflows: Read and write, and accept it for the installation")
        main, c = self._candidate()
        if (changed := self.host.mirror.changed_paths(main, c)) != [FILE]:
            raise ValidationError(f"the commit changes {changed}, not only {FILE}")
        there = self.host._remote_head(BRANCH)
        if there not in (None, c):
            raise Conflict(f"the branch {BRANCH} is there at {there[:12]} with something else: delete it on GitHub, then start this again")
        if there is None:
            r = self.host._git("push", "--porcelain", f"--force-with-lease=refs/heads/{BRANCH}:", "--", self.host.config.remote,
                               f"{c}:refs/heads/{BRANCH}", ok=(0, 1))
            if r.returncode:
                raise Conflict(f"GitHub did not take the branch: {(r.stdout + r.stderr).strip()[-300:]}")
        pr = self._pull_request(c)
        self.say(f"pull request opened by {self.login}: https://github.com/{self.s.repository}/pull/{pr['number']}")
        self.say(f"it changes one file, {FILE}, at commit {c}")
        self.say("now take the right Workflows away from the App again; then read the file, approve the pull request and merge it on GitHub")
        return True

    def _pull_request(self, c: str) -> Any:
        repo = self.s.repository
        for p in self.client.listing(f"/repos/{repo}/pulls", query={"state": "open", "head": f"{repo.split('/')[0]}:{BRANCH}"}):
            if p["head"]["ref"] == BRANCH and p["head"]["sha"] == c:
                if p["user"]["login"] != self.login:
                    raise Conflict(f"pull request {p['number']} was opened by {p['user']['login']}, not by the App: close it, then start this again")
                return p
        got = self.client.request("POST", f"/repos/{repo}/pulls", {"title": TITLE, "body": BODY, "head": BRANCH, "base": "main"})
        if got.status != 201:
            raise ValidationError(f"GitHub did not open the pull request: {got.message}")
        return got.body


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--repository", default="pmgarg/asmh-demo-product")
    ap.add_argument("--app-id", required=True)
    ap.add_argument("--key", type=Path, default=Path("~/.asmh-owner/asmh-demo-app.pem"))
    ap.add_argument("--state", type=Path, default=Path("~/.asmh-owner/path-run-workflow"))
    a = ap.parse_args(argv)
    public_roots()
    c = None
    try:
        c = WorkflowFile(Setup(a.repository, a.app_id, a.key.expanduser(), a.state.expanduser()))
        return 0 if c.propose() else 1
    except AsmhError as e:
        print(f"STOPPED: {e.detail}", file=sys.stderr)
        return 2
    finally:
        if c is not None:
            c.close()


if __name__ == "__main__":
    raise SystemExit(main())
