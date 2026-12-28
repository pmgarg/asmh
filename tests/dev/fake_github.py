"""A local server that answers like the part of GitHub's REST API that asmh.api.integrations uses, over a real bare Git repository. A STAND-IN:
what is shown against it proves no acceptance of FR-IN-01 or FR-IN-02 (both are demonstrations on the real host).

It enforces what the host enforces on a merge (sha, open, checks, approvals, up to date) by its own reading of its own state, and
``lose`` / ``down`` make it lose answers or be out of service. Written from the published API (docs.github.com, read 2026-12-28)."""
from __future__ import annotations

import json
import re
import subprocess
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

BOT, REPO = "asmh-harness[bot]", "acme/shop"
PROTECTED = {"required_status_checks": {"strict": True, "contexts": ["tests"], "checks": [{"context": "tests", "app_id": 15368}]},
             "enforce_admins": {"enabled": True},
             "required_pull_request_reviews": {"required_approving_review_count": 1, "require_code_owner_reviews": True, "dismiss_stale_reviews": True},
             "allow_force_pushes": {"enabled": False}, "allow_deletions": {"enabled": False}, "required_linear_history": {"enabled": False}}


class FakeGitHub:
    def __init__(self, repo: Path) -> None:
        self.repo, self.pulls, self.reviews, self.runs = repo, {}, {}, []
        self.issues, self.events, self.comments = {}, {}, {}
        self.people = {"olivia": "admin", "rita": "write", "tom": "triage"}
        self.number, self.name = 1001, REPO
        self.teams, self.protection = {}, json.loads(json.dumps(PROTECTED))
        self.lose, self.down, self.calls, self.tokens = [], False, [], []       # lose: (method, path regex): done, but the answer never comes
        self.enforce, self._id = True, 100
        fake = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *_a): pass

            def _go(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(n)) if n else None
                p = urllib.parse.urlsplit(self.path)
                fake.calls.append((self.command, p.path))
                fake.tokens.append(self.headers.get("Authorization"))
                if fake.down:
                    return self._say(503, {"message": "unavailable"})
                code, out = fake.answer(self.command, p.path, dict(urllib.parse.parse_qsl(p.query)), body)
                for x in list(fake.lose):
                    if x[0] == self.command and re.search(x[1], p.path):
                        fake.lose.remove(x)
                        self.close_connection = True
                        return self.connection.close()
                self._say(code, out)

            def _say(self, code, out):
                raw = json.dumps(out).encode()
                self.send_response(code)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
            do_GET = do_POST = do_PUT = do_PATCH = _go
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.server.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    # ---------------------------------------------------------------- what people and runners do on the host
    def git(self, *a, stdin=None):
        ident = {f"GIT_{w}_{k}": v for w in ("AUTHOR", "COMMITTER") for k, v in (("NAME", "GitHub"), ("EMAIL", "noreply@github.invalid"))}
        r = subprocess.run(["git", "-C", str(self.repo), *a], capture_output=True, text=True, input=stdin, env={"PATH": "/usr/bin:/bin", **ident})
        return r.stdout.strip() if r.returncode == 0 else None

    def head(self, branch): return self.git("rev-parse", "-q", "--verify", f"refs/heads/{branch}")

    def nid(self):
        self._id += 1
        return self._id

    def check(self, sha, conclusion="success", name="tests", app="github-actions", status="completed"):
        self.runs.append({"id": self.nid(), "name": name, "head_sha": sha, "status": status, "conclusion": conclusion, "app": {"slug": app}})

    def says(self, n, login, state="APPROVED", sha=None, kind="User"):
        self.reviews.setdefault(n, []).append({"id": self.nid(), "user": {"login": login, "type": kind}, "state": state,
                                               "commit_id": sha or self._pull(n)["head"]["sha"]})

    def issue(self, n, title, body="", label_by="tom", author="stranger", label="asmh"):
        self.issues[n] = {"number": n, "title": title, "body": body, "state": "open", "user": {"login": author}, "labels": [], "updated_at": "t"}
        if label_by:
            self.issues[n]["labels"] = [{"name": label}]
            self.events.setdefault(n, []).append({"event": "labeled", "label": {"name": label}, "actor": {"login": label_by}})

    # ---------------------------------------------------------------- the API
    def _pull(self, n):
        p = self.pulls[n]
        sha = self.head(p["branch"]) if p["state"] == "open" else p["sha"]
        p["sha"] = sha or p["sha"]
        return {"number": n, "state": p["state"], "title": p["title"], "body": p["body"], "user": {"login": p["by"]}, "merged_at": p["merged"],
                "draft": False, "mergeable": True, "base": {"ref": p["base"]},
                "head": {"ref": p["branch"], "sha": p["sha"], "repo": {"full_name": REPO}}}

    def _change(self, base, sha):
        """What `sha` changes since it left `base`, without the place in the history."""
        diff = self.git("diff", self.git("merge-base", base, sha), sha)
        return diff and self.git("patch-id", "--stable", stdin=diff + "\n").split(" ")[0]

    def _reviews(self, n):
        """As GitHub does it (seen in pull request 8 of the test repository, 28 December 2026): an approval of an earlier head is shown as one of
        the present head when both make the same change to the base branch, as after bringing the branch up to date."""
        now, base, rows = self._pull(n)["head"]["sha"], self.pulls[n]["base"], self.reviews.get(n, [])
        for r in rows if self.pulls[n]["state"] == "open" else ():      # it stays so after the merge
            if (r["state"] == "APPROVED" and r["commit_id"] != now and self.git("merge-base", "--is-ancestor", r["commit_id"], now) is not None
                    and (c := self._change(base, now)) and c == self._change(base, r["commit_id"])):
                r["commit_id"] = now
        return rows

    def _merge(self, n, b):
        p, pr = self.pulls[n], self._pull(n)
        sha, base = pr["head"]["sha"], self.head(self.pulls[n]["base"])
        if p["state"] != "open":
            return 405, {"message": "Pull Request is not mergeable"}
        if b.get("sha") != sha:
            return 409, {"message": "Head branch was modified. Review and try the merge again."}
        if self.enforce and self.protection:
            green = {r["name"] for r in self.runs if r["head_sha"] == sha and r["conclusion"] == "success"}
            yes = {r["user"]["login"] for r in self._reviews(n) if r["state"] == "APPROVED" and r["commit_id"] == sha} - {p["by"]}
            if not set(self.protection["required_status_checks"]["contexts"]) <= green or not yes:
                return 405, {"message": "At least 1 approving review and all required checks are required"}
            if self.git("merge-base", base, sha) != base:
                return 405, {"message": "Head branch is out of date"}
        tree = self.git("merge-tree", "--write-tree", base, sha).split("\n")[0]
        mc = self.git("commit-tree", tree, "-p", base, "-p", sha, stdin=f"{b['commit_title']}\n\n{b['commit_message']}\n")
        self.git("update-ref", f"refs/heads/{p['base']}", mc, base)
        p.update(state="closed", merged="now")
        return 200, {"merged": True, "sha": mc}

    def answer(self, m, path, q, b):
        rows = None
        r = path.removeprefix(f"/repos/{REPO}")
        if m == "GET" and (x := re.fullmatch(r"/collaborators/(.+)/permission", r)):
            role = self.people.get(x[1], "read")
            return 200, {"permission": {"maintain": "write", "triage": "read"}.get(role, role), "role_name": role}
        if m == "GET" and (x := re.fullmatch(r"/orgs/(\S+)/teams/(\S+)/memberships/(\S+)", path)):
            return (200, {"state": "active"}) if x[3] in self.teams.get(f"{x[1]}/{x[2]}", ()) else (404, {"message": "Not Found"})
        if m == "GET" and r == "":
            return 200, {"id": self.number, "full_name": self.name}
        if m == "GET" and re.fullmatch(r"/branches/\S+/protection", r):
            return (200, self.protection) if self.protection else (404, {"message": "Branch not protected"})
        if r == "/pulls" and m == "POST":
            if self.head(b["head"]) is None or any(p["branch"] == b["head"] and p["state"] == "open" for p in self.pulls.values()):
                return 422, {"message": "Validation Failed"}
            n = self.nid()
            self.pulls[n] = {"state": "open", "title": b["title"], "body": b["body"], "by": BOT, "merged": None, "branch": b["head"],
                             "base": b["base"], "sha": None}
            return 201, self._pull(n)
        if r == "/pulls":
            rows = [self._pull(n) for n, p in self.pulls.items() if q.get("head") in (None, f"{REPO.split('/')[0]}:{p['branch']}")]
        elif x := re.fullmatch(r"/pulls/(\d+)", r):
            if int(x[1]) not in self.pulls:
                return 404, {"message": "Not Found"}
            if m == "PATCH":
                self.pulls[int(x[1])].update(b)
            return 200, self._pull(int(x[1]))
        elif m == "PUT" and (x := re.fullmatch(r"/pulls/(\d+)/merge", r)):
            return self._merge(int(x[1]), b)
        elif x := re.fullmatch(r"/pulls/(\d+)/reviews", r):
            rows = self._reviews(int(x[1]))
        elif x := re.fullmatch(r"/commits/(\w+)/check-runs", r):
            got = [c for c in self.runs if c["head_sha"] == x[1]]
            return 200, {"total_count": len(got), "check_runs": self._page(got, q)}
        elif r == "/issues":
            rows = [i for i in self.issues.values() if i["state"] == "open" and q.get("labels") in {lb["name"] for lb in i["labels"]}]
        elif x := re.fullmatch(r"/issues/(\d+)(/events|/comments)?", r):
            n = int(x[1])
            if n not in self.issues:
                return 404, {"message": "Not Found"}
            if m == "POST":
                c = {"id": self.nid(), "body": b["body"], "user": {"login": BOT}}
                self.comments.setdefault(n, []).append(c)
                return 201, c
            if not x[2]:
                return 200, self.issues[n]
            rows = (self.events if x[2] == "/events" else self.comments).get(n, [])
        if rows is None:
            return 404, {"message": f"the stand-in has no {m} {path}"}
        return 200, self._page(rows, q)

    @staticmethod
    def _page(rows, q):
        n, k = int(q.get("page", 1)), int(q.get("per_page", 30))
        return rows[(n - 1) * k:n * k]
