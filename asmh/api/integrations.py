"""C01.2 integrations: repository host and issue tracker (S3.1.1, S3.1.2; FR-IN-01, FR-IN-02; LLD C01.2, C02.6, C03.10, C03.13).

**Repository host.** The controller's own bare repository (`asmh.sched` GitHost, here ``mirror``) stays the place where merge trees are
computed and tested. The remote host is where people see, review and protect the change. For one verified candidate:

1. :meth:`RepositoryHostAdapter.deliver` brings the task's branch ``asmh/<task-id>`` and its pull request, which names the requirements, the
   evidence and the issue, to the host. It writes nothing itself. For each write that is missing (`WRITES`) it records a TICKET intent bound to all
   its parameters and refuses until that intent has a confirmed or reconciled outcome (CR-0120). The side-effect executor makes the write.
2. :meth:`RepositoryHostAdapter.review` gives the coded reasons why the host does not let this pull request be merged yet: branch protection,
   required checks of trusted runners, code owners. It only reads. An empty list is no authorisation: the integration controller decides.
3. :meth:`RepositoryHostAdapter.perform` is the MERGE target of the side-effect executor. It asks everything of step 2 again, merges the bound
   commit with the intent's trailer, and brings the merge commit into the mirror through the source provenance log and the protected-branch
   guard. :meth:`RepositoryHostAdapter.observe` finds the merge again by its trailer after a crash or a lost answer and finishes the mirror's half.
4. :meth:`RepositoryHostAdapter.refresh` brings commits that others put on the target branch into the mirror.

Which repository is the project's is no parameter of a request: it is the composed configuration, held together with the number the host gives the
repository in ``record:repository_host`` (:meth:`RepositoryHostAdapter.bind`), and asked again on the host before every write.

What is trusted, and who can write it: the host's answers, over TLS, for the state of the pull request, reviews and check runs; the review of a
person with write access to the repository; a check run only of a runner app that the trust policy names; CODEOWNERS and the protected
paths of the TARGET revision, never of the candidate. A pull request's text, a comment, a branch name and a label prove nothing.

The harness has its own account on the host (a GitHub App): the host lets nobody approve their own pull request, so a person can approve what
the harness opened, and an approval of the harness's own account counts for nothing here either.

**Issue tracker.** An issue that a person with triage rights marked with the intake label becomes a SUBMITTED PROJECT_REQUEST of the project
(:meth:`IssueTrackerAdapter.import_issue`): the text of an outsider starts nothing, a person of the project accepts it (K4 requests/{id}:accept).
Status goes back as TICKET intents, one comment per event, found again by the intent id that the comment carries.
"""
from __future__ import annotations

import base64
import hashlib
import os
import re
import subprocess
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Mapping, Sequence

from asmh.api import code_owners
from asmh.api.github_rest import RestClient
from asmh.core.api import (Conflict, NotFound, Outage, PolicyDenied, ReadView, Unavailable, ValidationError, is_id, new_id, record_digest,
                           submit_intent, thaw)
from asmh.security.api import INTEGRATION_CONTROLLER, guarded_update

BRANCH_PREFIX = "asmh/"            # task branches asmh/<task-id> (C01.2)
MERGE_INTENT, TICKET_INTENT = "MERGE", "TICKET"
TRAILER = "ASMH-Merge-Intent"      # the trailer GitHost reads (asmh.sched.integration.githost; a test holds both equal)
PULL_REQUEST = "pull_request"      # record of the task's pull request (id: pull_request_id)
REPOSITORY_HOST = "repository_host"          # record of the project's repository (id: the project)
PUSH, OPEN, UPDATE = "push", "pull_request.open", "pull_request.update"
WRITES = frozenset({PUSH, OPEN, UPDATE})     # what the harness writes on the repository host besides the merge, each as a TICKET intent
WRITE_ORIGIN = "pull-request:"               # origin of those intents: the pull request's record
OPEN_STATES = frozenset({"INTENDED", "EXECUTING", "UNKNOWN", "MISMATCH"})    # an intent without a confirmed or reconciled outcome
CONTROLLER = {"id": INTEGRATION_CONTROLLER, "kind": "service"}
ISSUE_TRACKER = {"id": "asmh-issue-tracker", "kind": "service"}
# the host's own automation: who changes these decides what a green check means, so a person does it, never a candidate
HOST_AUTOMATION = (".github/workflows/", ".github/actions/")
WRITERS = frozenset({"write", "maintain", "admin"})
TRIAGERS = WRITERS | {"triage"}
SHA = re.compile(r"[0-9a-f]{40}\Z")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+\Z")
GIT_TIMEOUT_S = 300
LISTED = 100                       # ids named in a pull request's text; the rest is counted
MAX_ISSUE_TEXT = 60_000
MAX_TICKET_TRIES = 3
COMMENT = "issue.comment"
MARK = "asmh-intent"

# reasons of `review` -> what they mean for the merge request. PLAN: only another candidate helps. WAIT: something outside it has to happen.
HOST_REASONS: Mapping[str, str] = {
    "HOST_PR_MISSING": "WAIT", "HOST_PR_CLOSED": "PLAN", "HOST_HEAD_MOVED": "WAIT", "HOST_BEHIND": "WAIT", "HOST_CONFLICT": "PLAN",
    "HOST_AUTOMATION_CHANGED": "PLAN", "HOST_PROTECTION": "WAIT", "HOST_CHECK_WAITING": "WAIT", "HOST_CHECK_FAILED": "PLAN",
    "HOST_CHECK_UNDECIDED": "WAIT", "HOST_OWNERS_UNREADABLE": "WAIT", "HOST_APPROVAL_MISSING": "WAIT", "HOST_CHANGES_REQUESTED": "PLAN",
    "HOST_UNREACHABLE": "WAIT"}
# reasons that wait for a named person: a worker does not count them as rounds without progress
HUMAN_WAITS = frozenset({"HOST_APPROVAL_MISSING", "HOST_PROTECTION", "HOST_OWNERS_UNREADABLE"})


class HostReason(str):
    """A reason (its text) with the stable ``code`` that decisions read, as asmh.verify's Reason."""
    code: str

    def __new__(cls, code: str, text: str) -> "HostReason":
        r = super().__new__(cls, text)
        r.code = code
        return r

    def __reduce__(self):
        return (HostReason, (self.code, str(self)))


@dataclass(frozen=True)
class HostConfig:
    host: str                      # e.g. github
    repository: str                # owner/name; must equal the trust policy's expected repository
    release_branch: str
    required_checks: Mapping[str, str]   # host check name -> gate id
    ci_runner_identities: Sequence[str]  # accepted only if also in the trust policy: `app:<slug>`
    harness_login: str = ""        # the harness's own account, e.g. asmh-harness[bot]
    git_url: str = ""              # empty: https://github.com/<repository>.git

    def __post_init__(self) -> None:
        if self.host != "github":
            raise ValidationError(f"no adapter for the host {self.host!r}")
        if not NAME.match(self.repository or "") or ".." in self.repository:
            raise ValidationError("repository is owner/name")
        if not self.release_branch or not self.harness_login:
            raise ValidationError("the release branch and the harness's own account are named")
        if not self.required_checks:
            raise ValidationError("no required check is named: every merge needs at least one (AT-FR-IN-01)")

    @property
    def remote(self) -> str:
        return self.git_url or f"https://github.com/{self.repository}.git"


@dataclass(frozen=True)
class TrackerConfig:
    tracker: str
    project_key: str               # owner/name of the repository whose issues are read
    intake_label: str = "asmh"
    harness_login: str = ""

    def __post_init__(self) -> None:
        if self.tracker != "github":
            raise ValidationError(f"no adapter for the tracker {self.tracker!r}")
        if not NAME.match(self.project_key or "") or ".." in self.project_key:
            raise ValidationError("project_key is owner/name")
        if not self.intake_label or not self.harness_login:
            raise ValidationError("the intake label and the harness's own account are named")


def stable_id(*parts: str) -> str:
    """The record id of one thing outside: the same in every process and after a restart."""
    return new_id("art", ms=0, rand=hashlib.sha256("\x00".join(("asmh.api.integrations", *parts)).encode()).digest()[:10])


def pull_request_id(project_id: str, task_id: str) -> str:
    return stable_id(PULL_REQUEST, project_id, task_id)


def _login(user: Any) -> str:
    return str((user or {}).get("login") or "") if isinstance(user, Mapping) else ""


def _same(a: str, b: str) -> bool:
    return bool(a) and a.casefold() == b.casefold()


def permission_of(client: RestClient, repository: str, login: str) -> str:
    """The person's permission in the repository as the host says it (`none` for a stranger)."""
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]*", login or ""):
        return "none"                                      # an app or no login at all: no person
    got = client.get(f"/repos/{repository}/collaborators/{login}/permission")
    if got.status == 404:
        return "none"
    if got.status != 200 or not isinstance(got.body, Mapping):
        raise Unavailable(f"the host does not say what {login} may do in {repository}: {got.message}")
    role = str(got.body.get("role_name") or "")
    return role if role in TRIAGERS else str(got.body.get("permission") or "none")


class RepositoryHostAdapter:
    """S3.1.1. The executor's MERGE target for a remote host, its TICKET target for `WRITES`, plus the operations the integration worker needs (module doc).

    ``mirror`` is the controller's GitHost, ``source`` its SourceTrack. ``trusted_runners()`` gives the runner identities of the trust policy in
    force. ``authorise(action_type, target, params)`` is the policy decision for a push or a pull request, asked before its intent is recorded: it returns
    nothing or raises PolicyDenied; without it nothing is written to the host. ``poll_s``: an answer of :meth:`review` is reused this long."""

    STORY = "S3.1.1"

    def __init__(self, config: HostConfig, credentials: RestClient, *, mirror: Any, source: Any, engine: Any, project_id: str,
                 git_token: Callable[[], str] | None = None, trusted_runners: Callable[[], Iterable[str]] = tuple,
                 authorise: Callable[[str, str, Mapping[str, Any]], None] | None = None, poll_s: float = 30.0) -> None:
        self.config, self.client, self.mirror, self.source = config, credentials, mirror, source
        self.engine, self.project_id, self.git_token = engine, project_id, git_token
        self.trusted_runners, self.authorise, self.poll_s = trusted_runners, authorise, poll_s
        self._seen: dict[tuple, tuple[float, list[HostReason]]] = {}
        self._lock = threading.RLock()                     # one git operation on the mirror's remote refs at a time

    # ------------------------------------------------------------------ git with the host
    def _git(self, *args: str, ok: Sequence[int] = (0,)) -> subprocess.CompletedProcess:
        """git in the mirror towards the host. The token goes by the environment, never on a command line."""
        env = {"PATH": "/usr/bin:/bin:/usr/local/bin", "HOME": "/nonexistent", "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0",
               "GIT_ALLOW_PROTOCOL": "https" if self.config.remote.startswith("https://") else "file", "LC_ALL": "C",
               **{k: v for k in ("HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy", "SSL_CERT_FILE", "GIT_SSL_CAINFO")
                  if (v := os.environ.get(k))}}
        if self.git_token is not None and self.config.remote.startswith("https://"):
            basic = base64.b64encode(f"x-access-token:{self.git_token()}".encode()).decode()
            env |= {"GIT_CONFIG_COUNT": "2", "GIT_CONFIG_KEY_0": f"http.{self.config.remote}.extraheader",
                    "GIT_CONFIG_VALUE_0": f"Authorization: Basic {basic}", "GIT_CONFIG_KEY_1": "http.followRedirects",
                    "GIT_CONFIG_VALUE_1": "false"}
        try:
            r = subprocess.run(["git", "-C", str(self.mirror.repo), "-c", "core.hooksPath=/dev/null", *args], env=env, capture_output=True,
                               text=True, errors="backslashreplace", timeout=GIT_TIMEOUT_S, stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            raise Outage(f"git {args[0]} with the host took more than {GIT_TIMEOUT_S} s") from None
        if r.returncode not in ok:
            raise Outage(f"git {args[0]} with the host failed: {r.stderr.strip()[-300:]}")
        return r

    def _remote_head(self, branch: str) -> str | None:
        out = self._git("ls-remote", "--refs", "--", self.config.remote, f"refs/heads/{branch}").stdout
        rows = [x.split("\t") for x in out.splitlines() if x]
        return next((sha for sha, ref in rows if ref == f"refs/heads/{branch}" and SHA.match(sha)), None)

    def release_head(self) -> str | None:
        """The commit the release branch is at on the host now (CR-0151)."""
        return self._remote_head(self.config.release_branch)

    def _fetch(self, branch: str) -> str | None:
        """The host's head of ``branch`` with its history, kept in the mirror under a ref of its own; no branch of the mirror moves."""
        with self._lock:
            head = self._remote_head(branch)
            if head is None:
                return None
            ref = f"refs/asmh/host/{branch}"
            self._git("fetch", "--no-tags", "--no-write-fetch-head", "--no-recurse-submodules", "--", self.config.remote,
                      f"+refs/heads/{branch}:{ref}")
            return self._git("rev-parse", "--verify", f"{ref}^{{commit}}").stdout.strip()

    def _merged(self, head: str, since: str, intent_id: str) -> str | None:
        """The commit on the first-parent line of ``head`` after ``since`` whose trailer names ``intent_id``."""
        out = self._git("log", "--first-parent", "--format=%H%x00%B%x01", head, f"^{since}").stdout
        for rec in out.split("\x01"):
            sha, _, body = rec.strip("\n").partition("\x00")
            if re.search(rf"^{TRAILER}: {re.escape(intent_id)}\s*$", body, re.M):
                return sha.strip()
        return None

    # ------------------------------------------------------------------ the pull request
    def _record(self, task_id: str) -> tuple[dict[str, Any], int]:
        with self.engine.store.read() as u:
            p = u.projections.get(f"record:{PULL_REQUEST}", pull_request_id(self.project_id, task_id))
        return ({}, 0) if p is None else (thaw(p.data), p.version)

    def _put(self, task_id: str, data: Mapping[str, Any], version: int, note: str) -> tuple[dict[str, Any], int]:
        p = self.engine.put_record(PULL_REQUEST, pull_request_id(self.project_id, task_id), dict(data), project_id=self.project_id,
                                   actor=CONTROLLER, idempotency_key=f"{note}:{version}", expected_version=version)
        return thaw(p.data), p.version

    def _decide(self, target: str, params: Mapping[str, Any]) -> None:
        if self.authorise is None:
            raise PolicyDenied("no policy decision is composed for writing to the repository host (fail closed)")
        self.authorise("api.call", target, {**params, "project_id": self.project_id, "repository": self.config.repository})

    def _merge_of(self, commit: str, target_revision: str, candidate: str) -> bool:
        """``commit`` is the merge of ``candidate`` onto ``target_revision`` with the tree Git itself makes of the two, and nothing else."""
        return (self.mirror.is_commit(commit) and self.mirror.parents_of(commit) == [target_revision, candidate]
                and self.mirror.tree_of(commit) == self.mirror.merge_tree(target_revision, candidate).tree)

    def _head_for(self, candidate: str, integrated: str | None) -> str:
        """What the task branch shows: the candidate when it contains the release branch, else the tested merge commit ``integrated``."""
        if not SHA.match(candidate or "") or (integrated is not None and not SHA.match(integrated)):
            raise ValidationError("a task branch needs a full commit id")
        now = self.mirror.head(self.config.release_branch)
        if integrated is None or now is None or self.mirror.is_ancestor(now, candidate):
            return candidate
        if not self._merge_of(integrated, now, candidate):
            raise Conflict(f"{integrated[:12]} is not the merge of candidate {candidate[:12]} onto {self.config.release_branch} at {now[:12]}: "
                           "integrate and verify again")
        return integrated

    @staticmethod
    def _shown(rec: Mapping[str, Any], candidate: str) -> str:
        """The commit that stands for ``candidate`` on the host by the record."""
        return str(rec["commit"]) if rec.get("candidate") == candidate and rec.get("commit") else candidate

    # ------------------------------------------------------------------ which repository it is
    def _said(self) -> dict[str, Any]:
        """The configured repository as the host names it now."""
        return {"host": self.config.host, **host_identity(self.client, self.config.repository), "release_branch": self.config.release_branch}

    def bind(self) -> None:
        """The repository of the project, recorded once with the host's own number for it. A later configuration that names another repository or
        another release branch for the same project is refused."""
        with self.engine.store.read() as u:
            had = u.projections.get(f"record:{REPOSITORY_HOST}", self.project_id)
            why = self.repository_refusal(ReadView(u)) if had is not None else None
        if had is not None:
            if why:
                raise PolicyDenied(why)
            return
        said = self._said()
        if not _same(said["name"], self.config.repository):
            raise PolicyDenied(f"{self.config.repository} is now called {said['name']}: the configuration names another repository")
        self.engine.put_record(REPOSITORY_HOST, self.project_id, said, project_id=self.project_id, actor=CONTROLLER, idempotency_key="bound",
                               expected_version=0)
        with self.engine.store.read() as u:
            why = self.repository_refusal(ReadView(u))
        if why:
            raise PolicyDenied(why)

    def repository_refusal(self, view: Any) -> str | None:
        """Why the configured repository is not the project's by the control plane's records, or None: the repository recorded when it was composed,
        the one the owner accepted as the product's starting point (CR-0151), and the one the project itself names."""
        mine, own = self.config, view.projection("project", self.project_id)
        rec = view.projection(f"record:{REPOSITORY_HOST}", self.project_id)
        if rec is None:
            return f"no repository is recorded for project {self.project_id}"
        want = (mine.host, mine.repository.casefold(), mine.release_branch)
        if (rec.data["host"], str(rec.data["name"]).casefold(), rec.data["release_branch"]) != want:
            return (f"the repository of project {self.project_id} is {rec.data['name']} with the release branch {rec.data['release_branch']}, "
                    f"not {mine.repository} with {mine.release_branch}")
        for b in view.projections("record:verified_baseline"):
            got = b.data.get("repository") if b.data.get("project_id") == self.project_id else None
            if got and got.get("number") != rec.data["number"]:
                return f"the owner accepted repository {got.get('name')}, number {got.get('number')}, for this product, not {mine.repository}"
        named = str((own.data.get("repository") if own is not None else None) or "")
        if named and not _same(re.sub(r"(?:\.git)?/?\Z", "", named), f"https://github.com/{mine.repository}"):
            return f"project {self.project_id} names the repository {named[:200]}, not {mine.repository}"
        return None

    def _known(self) -> None:
        """Asked before every write and with every look or answer that settles one: the name still leads to the recorded repository. A name can be given
        to another one, and what stands there says nothing about this project's writes."""
        with self.engine.store.read() as u:
            why = self.repository_refusal(ReadView(u))
            rec = u.projections.get(f"record:{REPOSITORY_HOST}", self.project_id)
        if why:
            raise PolicyDenied(why)
        if why := moved(self.client, self.config.repository, rec.data["number"]):
            raise PolicyDenied(why)

    # ------------------------------------------------------------------ one write, one intent (CR-0120)
    def _writes(self, task_id: str) -> list[tuple[str, str, dict[str, Any]]]:
        """(intent, state, params) of every write for this task's branch and pull request, oldest first."""
        origin = WRITE_ORIGIN + pull_request_id(self.project_id, task_id)
        with self.engine.store.read() as u:
            rows = [(p.entity_id, p.state, thaw(p.data)["params"]) for p in u.projections.list("side_effect_intent")
                    if p.data.get("origin") == origin and p.data.get("kind") == TICKET_INTENT and p.data.get("project_id") == self.project_id]
        return sorted(rows)

    def unsettled(self, task_id: str) -> str | None:
        """The write of this task whose outcome is neither confirmed nor reconciled, in words, or None."""
        for iid, state, b in self._writes(task_id):
            if state in OPEN_STATES:
                return f"{b['operation']} of task {task_id} (intent {iid}) is {state}" + (
                    ": the host shows something else than was written, the owner resolves it" if state == "MISMATCH" else ", its outcome is not confirmed yet")
        return None

    def _write(self, task_id: str, operation: str, target: str, **params: Any) -> None:
        """Records the intent of one write, with all that it depends on, and refuses to go on: the executor makes the write, and the next call finds
        its outcome. ``sequence`` counts the writes of the task that had an outcome, so that the same write can be needed twice."""
        had = self._writes(task_id)
        with self.engine.store.read() as u:
            busy = [p.entity_id for p in u.projections.list("side_effect_intent") if p.data.get("target") == target and p.state in ("EXECUTING", "UNKNOWN")]
        if busy:
            raise Unavailable(f"{operation} of task {task_id} waits for the outcome of intent {busy[0]} on the same target")
        b = {"operation": operation, "project_id": self.project_id, "repository": self.config.repository, "task": task_id,
             "branch": BRANCH_PREFIX + task_id, "sequence": 1 + sum(s != "ABORTED" for _i, s, _b in had), **params}
        self._decide(target, b)
        rec, version = self._record(task_id)
        digest = record_digest(b)
        if rec.get("writing") != digest:                   # the record names the write first: the decision at the claim reads its author there
            self._put(task_id, {**rec, "task": task_id, "branch": b["branch"], "writing": digest}, version, f"writing:{digest}")
        iid = submit_intent(self.engine, TICKET_INTENT, target, b, project_id=self.project_id, actor=CONTROLLER,
                            origin=WRITE_ORIGIN + pull_request_id(self.project_id, task_id),
                            idempotency_key=f"{digest}:{sum(s == 'ABORTED' and x == b for _i, s, x in had)}")
        raise Unavailable(f"{operation} of task {task_id} is recorded as intent {iid}; its outcome is not confirmed yet")

    def write_target(self, b: Mapping[str, Any]) -> str:
        return f"{self.config.repository}:{BRANCH_PREFIX + str(b.get('task')) if b.get('operation') == PUSH else self.config.release_branch}"

    def write_refusal(self, view: Any, data: Mapping[str, Any]) -> str | None:
        """Why this write is not one of this project's own repository, its task's own branch, its recorded pull request and its release branch, by the
        configuration and the records in ``view``, or None. Which task and commit may be delivered is the plane's part (asmh.sched.code_host)."""
        b = thaw(data.get("params") or {})
        if data.get("kind") != TICKET_INTENT or b.get("operation") not in WRITES:
            return "no write on a repository host"
        if data.get("project_id") != self.project_id or b.get("project_id") != self.project_id:
            return f"it is for project {b.get('project_id')}, this repository belongs to {self.project_id}"
        if b.get("repository") != self.config.repository:
            return f"it names the repository {b.get('repository')}, the project's is {self.config.repository}"
        if why := self.repository_refusal(view):
            return why
        rid = pull_request_id(self.project_id, str(b.get("task")))
        rec = view.projection(f"record:{PULL_REQUEST}", rid)
        if rec is None or data.get("origin") != WRITE_ORIGIN + rid or rec.data.get("writing") != data.get("params_digest") \
                or data.get("params_digest") != record_digest(b):
            return "the task's pull request record does not name this write"
        if b.get("branch") != BRANCH_PREFIX + str(b.get("task")) or data.get("target") != self.write_target(b):
            return f"its target {data.get('target')} is not the task's own branch or the release branch"
        if b["operation"] != PUSH and b.get("base") != self.config.release_branch:
            return f"it goes to {b.get('base')}, the project's release branch is {self.config.release_branch}"
        if b["operation"] != PUSH and rec.data.get("commit") != b.get("commit"):
            return "the commit it names was not pushed"
        if b["operation"] == UPDATE:
            if type(rec.data.get("number")) is not int:
                return f"it names pull request {b.get('number')}, and the task's record holds no number"
            if rec.data["number"] != b.get("number"):
                return f"it names pull request {b.get('number')}, the task's is {rec.data['number']}"
            if b.get("previous_text") is None or b["previous_text"] != self._last_text(view, str(b["task"])):
                return "the text it replaces is not the one that the harness wrote last"
        return None

    def _write_binding(self, intent: Mapping[str, Any]) -> dict[str, Any]:
        with self.engine.store.read() as u:
            why = self.write_refusal(ReadView(u), intent)
        if why:
            raise PolicyDenied(why)
        return thaw(intent["params"])

    def _make(self, b: Mapping[str, Any]) -> dict[str, Any]:
        """The write itself, by the executor. What is there already is not written again."""
        repo, branch = self.config.repository, b["branch"]
        if b["operation"] == PUSH:
            with self._lock:
                seen, said = self._look(b)
                if seen == "DIFFERENT":
                    raise Conflict(f"branch {branch} on the host is at {said['head']}, not at {b['expected'] or 'no commit'}: nothing is overwritten")
                if seen == "ABSENT":
                    r = self._git("push", "--porcelain", f"--force-with-lease=refs/heads/{branch}:{b['expected']}", "--", self.config.remote,
                                  f"{b['commit']}:refs/heads/{branch}", ok=(0, 1))
                    if r.returncode != 0:
                        raise Conflict(f"the host did not take branch {branch}: {(r.stdout + r.stderr).strip()[-300:]}")
            seen, said = self._look(b)
            if seen != "PRESENT":
                raise Conflict(f"the host does not show the push of {branch}: {said}")
            return said
        title, body = self._text(b)
        if (looked := self._look(b))[0] == "PRESENT":
            return looked[1]
        if looked[0] == "DIFFERENT":
            raise Conflict(f"the host shows another pull request: {looked[1]}")
        if b["operation"] == OPEN:
            got = self.client.request("POST", f"/repos/{repo}/pulls", {"title": title, "head": branch, "base": b["base"], "body": body})
            if got.status != 201 or not isinstance(got.body, Mapping):
                raise Unavailable(f"the host did not open a pull request for {branch}: {got.message}")
        else:
            got = self.client.request("PATCH", f"/repos/{repo}/pulls/{int(b['number'])}", {"title": title, "body": body})
            if got.status != 200 or not isinstance(got.body, Mapping):
                raise Unavailable(f"the host did not change pull request {b['number']}: {got.message}")
        self._known()                                          # the answer counts only when the name still leads to the recorded repository
        seen, said = self._compare(b, dict(got.body))
        if seen != "PRESENT":
            raise Conflict(f"the host's answer is not what was written: {said}")
        return said

    def _look(self, b: Mapping[str, Any]) -> tuple[str, dict[str, Any]]:
        """What the host shows of one write: PRESENT, ABSENT (as before it), or DIFFERENT (somebody else's work). Asked of the recorded repository only, which
        is asked before the look and after it."""
        self._known()
        seen = self._shows(b)
        self._known()
        return seen

    def _shows(self, b: Mapping[str, Any]) -> tuple[str, dict[str, Any]]:
        if b["operation"] == PUSH:
            there = self._remote_head(b["branch"])
            return "PRESENT" if there == b["commit"] else "ABSENT" if (there or "") == b["expected"] else "DIFFERENT", {"head": there}
        repo = self.config.repository
        if b["operation"] == UPDATE:
            got = self.client.get(f"/repos/{repo}/pulls/{int(b['number'])}")
            if got.status != 200 or not isinstance(got.body, Mapping):
                raise Unavailable(f"the host does not show pull request {b['number']}: {got.message}")
            return self._compare(b, dict(got.body))
        rows = [p for p in self.client.listing(f"/repos/{repo}/pulls", query={"state": "all", "head": f"{repo.split('/')[0]}:{b['branch']}"})
                if isinstance(p, Mapping) and (p.get("head") or {}).get("ref") == b["branch"] and int(p.get("number") or 0) > int(b["previous"])]
        return self._compare(b, dict(max(rows, key=lambda p: int(p["number"])))) if rows else ("ABSENT", {"previous": b["previous"]})

    def _compare(self, b: Mapping[str, Any], pr: Mapping[str, Any]) -> tuple[str, dict[str, Any]]:
        """One pull request of the host against what the intent binds: whose it is, its branch, its target branch and, for an update, its text: the
        intended one is PRESENT, the one it replaces is ABSENT, any other is somebody else's and DIFFERENT. A text that somebody changed after the
        opening does not undo the opening."""
        said = {"pull_request": int(pr.get("number") or 0), "by": _login(pr.get("user"))[:100], "base": str((pr.get("base") or {}).get("ref"))[:100],
                "text": self._text_digest(pr)}
        if not self._own(pr, b["branch"]) or said["base"] != b["base"] or b["operation"] == UPDATE and said["pull_request"] != b["number"]:
            return "DIFFERENT", said
        if b["operation"] != UPDATE or said["text"] == b["text"]:
            return "PRESENT", said
        return ("ABSENT" if said["text"] == b["previous_text"] else "DIFFERENT"), said

    @staticmethod
    def _text_digest(pr: Mapping[str, Any]) -> str:
        return record_digest({"title": pr.get("title") or "", "body": (pr.get("body") or "").replace("\r\n", "\n")})

    def _last_text(self, view: Any, task_id: str) -> str | None:
        """The digest of the text that the harness's last settled write put on the task's pull request: the only text it may replace. An update that the
        owner resolved as not made does not count."""
        origin = WRITE_ORIGIN + pull_request_id(self.project_id, task_id)
        rows = [thaw(p.data) for p in view.projections("side_effect_intent") if p.data.get("origin") == origin and p.data.get("kind") == TICKET_INTENT
                and p.data.get("project_id") == self.project_id
                and (p.state == "CONFIRMED" or p.state == "RECONCILED" and (p.data.get("resolution") or {}).get("observed") == "PRESENT")]
        mine = [d["params"] for d in rows if d["params"]["operation"] in (OPEN, UPDATE)]
        return max(mine, key=lambda b: b["sequence"])["text"] if mine else None

    def push_task_branch(self, task_id: str, commit: str, *, candidate: str | None = None) -> str:
        """The task's branch on the host is at exactly ``commit``, which stands for ``candidate`` (none named: itself), and recorded so. When it is
        not there yet the push is recorded as an intent and this refuses (`_write`). A branch that somebody else moved is never overwritten."""
        candidate = candidate or commit
        if not is_id(task_id, "tsk") or not SHA.match(commit or ""):
            raise ValidationError("a task branch needs a task id and a full commit id")
        branch = BRANCH_PREFIX + task_id
        changed = self._automation(commit)
        if changed:
            raise PolicyDenied(changed[0], issues=changed)
        if why := self.unsettled(task_id):
            raise Unavailable(why)
        there = self._remote_head(branch)
        self._known()
        rec, version = self._record(task_id)
        if there != commit:
            ours = {rec.get("commit"), None} | {b["commit"] for _i, s, b in self._writes(task_id) if b["operation"] == PUSH and s != "ABORTED"}
            if there not in ours:
                raise Conflict(f"branch {branch} on the host is at {str(there)[:12]}, which the harness did not push: somebody else changed it. "
                               "Delete the branch on the host or take the commit back; nothing is overwritten")
            self._write(task_id, PUSH, self.write_target({"operation": PUSH, "task": task_id}), commit=commit, candidate=candidate, expected=there or "")
        if rec.get("commit") != commit or rec.get("candidate") != candidate:
            self._put(task_id, {**rec, "task": task_id, "branch": branch, "commit": commit, "candidate": candidate, "writing": None}, version,
                      f"pushed:{commit}")
        return branch

    def _automation(self, commit: str) -> list[HostReason]:
        head = self.mirror.head(self.config.release_branch)
        paths = [p for p in (self.mirror.changed_paths(head, commit) if head else ()) if p.startswith(HOST_AUTOMATION)]
        return [HostReason("HOST_AUTOMATION_CHANGED", f"the candidate changes the host's own automation {paths[:5]}: that decides what a green "
                                                      "check means, so a person changes it on the host, never a candidate")] if paths else []

    def _find(self, task_id: str, rec: Mapping[str, Any]) -> dict[str, Any] | None:
        """The task's pull request as the host has it now: by its recorded number while that one is open, else by its branch
        (the open one, else the newest)."""
        repo, branch = self.config.repository, BRANCH_PREFIX + task_id
        rows: list[Any] = []
        if rec.get("number"):
            got = self.client.get(f"/repos/{repo}/pulls/{int(rec['number'])}")
            if got.status != 200:
                raise Unavailable(f"the host does not show pull request {rec['number']}: {got.message}")
            rows = [got.body]
        if not rec.get("number") or rows[0].get("state") != "open":      # a newer one may stand beside the recorded one that was closed
            rows = rows + self.client.listing(f"/repos/{repo}/pulls", query={"state": "all", "head": f"{repo.split('/')[0]}:{branch}"})
        mine = [p for p in rows if isinstance(p, Mapping) and self._own(p, branch)]
        mine.sort(key=lambda p: (p.get("state") == "open", int(p.get("number") or 0)))
        return dict(mine[-1]) if mine else None

    def _own(self, pr: Mapping[str, Any], branch: str) -> bool:
        head = pr.get("head") or {}
        return (_same(_login(pr.get("user")), self.config.harness_login) and head.get("ref") == branch
                and _same(str((head.get("repo") or {}).get("full_name") or ""), self.config.repository))

    def _text(self, b: Mapping[str, Any]) -> tuple[str, str]:
        """Title and text of the pull request from what the intent binds."""
        reqs = b["requirements"]
        title = f"{b['task']}: {', '.join(reqs[:3])}{' and more' if len(reqs) > 3 else ''}"
        body = self._body(b["task"], b["candidate"], b["commit"], reqs, b["evidence"], None if b["issue"] is None else {"number": b["issue"]})
        if b.get("text") not in (None, record_digest({"title": title, "body": body})):
            raise ValidationError("the text of the pull request is not the one the intent binds")
        return title, body

    def open_pull_request(self, task_id: str, *, requirement_ids: Sequence[str], evidence_ids: Sequence[str]) -> Mapping[str, Any]:
        """The pull request of the pushed task branch, opened or brought up to date. Returns its record."""
        rec, version = self._record(task_id)
        if not rec.get("commit"):
            raise Conflict(f"the branch of task {task_id} is not on the host yet")
        repo, base = self.config.repository, self.config.release_branch
        issue = self.issue_of_project()
        reqs, evs = sorted(set(map(str, requirement_ids))), sorted(set(map(str, evidence_ids)))
        if not reqs or not evs:
            raise ValidationError("a pull request names the requirements and the evidence it stands on")
        if why := self.unsettled(task_id):
            raise Unavailable(why)
        bound = {"task": task_id, "base": base, "commit": rec["commit"], "candidate": rec["candidate"], "requirements": reqs, "evidence": evs,
                 "issue": None if issue is None else issue["number"]}
        title, body = self._text(bound)
        bound["text"] = record_digest({"title": title, "body": body})
        target = self.write_target({"operation": OPEN})
        there, previous = self._find(task_id, rec), 0
        self._known()
        if there is not None and there.get("state") != "open" and rec.get("opened_for") != rec["candidate"] \
                and (there.get("head") or {}).get("sha") != rec["commit"]:
            there, previous = None, int(there["number"])   # it was about an earlier candidate: this one gets a pull request of its own
        if there is not None and there.get("state") != "open" and there.get("merged_at") is None:
            raise PolicyDenied(f"pull request {there['number']} of task {task_id} was closed without a merge: a person said no on the host",
                               issues=[HostReason("HOST_PR_CLOSED", f"pull request {there['number']} was closed without a merge")])
        bound.pop("task")
        if there is None:
            self._write(task_id, OPEN, target, previous=previous, **bound)
        if (there.get("base") or {}).get("ref") != base:
            raise Conflict(f"pull request {there['number']} of task {task_id} goes to {str((there.get('base') or {}).get('ref'))[:80]!r}, not to {base!r}")
        if rec.get("number") != int(there["number"]):          # the harness's own (`_find`): an update is made only for a number that is recorded
            rec, version = self._put(task_id, {**rec, "number": int(there["number"])}, version, f"found:{int(there['number'])}")
        with self.engine.store.read() as u:
            last = self._last_text(ReadView(u), task_id)
        if there.get("state") == "open" and self._text_digest(there) != bound["text"] and last != bound["text"]:
            # it replaces the harness's own last text. Where somebody changed that, nothing is overwritten and the owner decides; a change of a text
            # that the harness has no newer one for simply stays
            self._write(task_id, UPDATE, target, number=int(there["number"]), previous_text=last, **bound)
        new = {**rec, "number": int(there["number"]), "url": f"https://github.com/{repo}/pull/{int(there['number'])}", "repository": repo,
               "opened_for": rec["candidate"], "target_branch": base, "requirements": reqs, "evidence": evs, "issue": issue, "text": bound["text"],
               "writing": None}
        return new if new == rec else self._put(task_id, new, version, f"opened:{new['text']}")[0]

    def _body(self, task_id: str, candidate: str, commit: str, reqs: Sequence[str], evs: Sequence[str], issue: Mapping[str, Any] | None) -> str:
        """Ids only: no text an agent wrote stands in the harness's name on the host."""
        def rows(ids: Sequence[str]) -> list[str]:
            return [f"- `{x}`" for x in ids[:LISTED]] + ([f"- and {len(ids) - LISTED} more"] if len(ids) > LISTED else [])
        for x in (*reqs, *evs):
            if not re.fullmatch(r"[A-Za-z0-9_.@:-]{1,120}", x):
                raise ValidationError(f"{x[:60]!r} is no requirement or evidence id")
        return "\n".join([f"Task `{task_id}` at commit `{candidate}`, verified by the harness before this pull request was opened.", "",
                          *([f"This branch shows `{commit}`: that commit merged onto the target branch, as it was tested.", ""]
                            if commit != candidate else []),
                          *([f"Issue: #{int(issue['number'])}", ""] if issue else []),
                          "Requirements:", *rows(reqs), "", "Evidence:", *rows(evs), "",
                          "The harness merges this pull request after the required checks and the code owners' approval. Merging it by hand is "
                          "treated as an outside change."])

    def deliver(self, task_id: str, commit: str, *, requirement_ids: Sequence[str], evidence_ids: Sequence[str],
                integrated: str | None = None) -> Mapping[str, Any]:
        """Branch and pull request of the verified candidate ``commit`` on the host. ``integrated``: the merge commit its integration
        verification ran on; the branch shows it when the release branch has moved on since the candidate was built, so that no rebuild is
        needed. Refuses (Unavailable) as long as one of its writes has no confirmed or reconciled outcome: what follows depends on them. Asks the
        host nothing once all is recorded."""
        if why := self.unsettled(task_id):
            raise Unavailable(why)
        rec, _v = self._record(task_id)
        head = self._head_for(commit, integrated)
        done = (rec.get("number") and rec.get("commit") == head and rec.get("candidate") == commit and not rec.get("writing")
                and rec.get("requirements") == sorted(set(map(str, requirement_ids)))
                and rec.get("evidence") == sorted(set(map(str, evidence_ids))) and rec.get("issue") == self.issue_of_project())
        if done:
            return rec
        self.push_task_branch(task_id, head, candidate=commit)
        self._seen = {k: v for k, v in self._seen.items() if k[0] != task_id}      # what was seen was about the branch before
        return self.open_pull_request(task_id, requirement_ids=requirement_ids, evidence_ids=evidence_ids)

    def issue_of_project(self) -> dict[str, Any] | None:
        """The issue behind the project's accepted request: {number, url, request}. None: the request did not come from an issue."""
        with self.engine.store.read() as u:
            p = u.projections.get("project", self.project_id)
            ref = {} if p is None else thaw(p.data).get("request_ref") or {}
            r = u.projections.get("record:project_request", str(ref.get("artifact_id") or "")) if ref.get("artifact_id") else None
        src = {} if r is None else thaw(r.data).get("source") or {}
        if src.get("kind") != "ISSUE" or not _same(str(src.get("repository") or ""), self.config.repository):
            return None
        return {"number": int(src["number"]), "url": src["url"], "request": r.entity_id}

    # ------------------------------------------------------------------ what the host asks for
    def branch_protection(self, branch: str) -> Mapping[str, Any]:
        """The protection in force on ``branch``: {enabled, problems[]}. A setting the host does not state counts as missing."""
        got = self.client.get(f"/repos/{self.config.repository}/branches/{branch}/protection")
        if got.status == 404:
            return {"enabled": False, "problems": [f"branch {branch} of {self.config.repository} is not protected (or the harness may not read it)"]}
        if got.status != 200 or not isinstance(got.body, Mapping):
            raise Unavailable(f"the host does not show the protection of {branch}: {got.message} (the App needs Administration: read)")
        b = got.body

        def on(key: str) -> bool | None:
            v = b.get(key)
            return v.get("enabled") if isinstance(v, Mapping) else None
        checks, reviews = b.get("required_status_checks") or {}, b.get("required_pull_request_reviews") or {}
        named = {str(c.get("context")) for c in checks.get("checks") or () if isinstance(c, Mapping)} | set(map(str, checks.get("contexts") or ()))
        out = [f"check {c!r} is not required" for c in sorted(set(self.config.required_checks) - named)]
        for bad, why in ((checks.get("strict") is not True, "branches need not be up to date before a merge, so an untested tree could be merged"),
                         (not isinstance(reviews.get("required_approving_review_count"), int) or reviews["required_approving_review_count"] < 1,
                          "no approval is required"),
                         (reviews.get("require_code_owner_reviews") is not True, "the code owners' review is not required"),
                         (on("enforce_admins") is not True, "administrators may pass over the rules"),
                         (on("allow_force_pushes") is not False, "force pushes are allowed"),
                         (on("allow_deletions") is not False, "the branch may be deleted"),
                         (on("required_linear_history") is True, "a linear history is required, which refuses merge commits")):
            if bad:
                out.append(why)
        return {"enabled": True, "problems": out}

    def code_owners(self, revision: str, paths: Sequence[str]) -> Mapping[str, Sequence[str]]:
        """path -> its owners by the CODEOWNERS file of ``revision``."""
        owners = code_owners.read(self.mirror.file_reader(revision))
        if owners.problems:
            raise ValidationError("; ".join(owners.problems[:5]))
        return {p: owners.owners_of(p) for p in paths}

    def ci_evidence(self, revision: str) -> Sequence[Mapping[str, Any]]:
        """The configured checks of ``revision`` as additional level 1 evidence: one row per check, from the newest run of a trusted runner.
        A run of another app is left out: it could be anybody's."""
        if not SHA.match(revision or ""):
            raise ValidationError("check results belong to a full commit id")
        trusted = set(self.config.ci_runner_identities) & set(self.trusted_runners())
        rows = self.client.listing(f"/repos/{self.config.repository}/commits/{revision}/check-runs", query={"filter": "latest"}, key="check_runs")
        out = []
        for name, gate in sorted(self.config.required_checks.items()):
            runs = [r for r in rows if isinstance(r, Mapping) and r.get("name") == name and r.get("head_sha") == revision
                    and f"app:{(r.get('app') or {}).get('slug')}" in trusted]
            row = {"check": name, "gate": gate, "revision": revision, "level": 1}
            if not runs:
                out.append({**row, "state": "MISSING", "outcome": "UNVERIFIABLE", "runner": None, "run": None, "said": "no run of a trusted runner"})
                continue
            r = max(runs, key=lambda x: int(x.get("id") or 0))
            said = r.get("conclusion")
            state = "DONE" if r.get("status") == "completed" else "RUNNING"
            # an answer that came and is wrong is FAIL; skipped, neutral, cancelled, timed out: nothing was decided
            outcome = {"success": "PASS", "failure": "FAIL"}.get(str(said), "UNVERIFIABLE") if state == "DONE" else "UNVERIFIABLE"
            out.append({**row, "state": state, "outcome": outcome, "runner": f"app:{r['app']['slug']}", "run": int(r.get("id") or 0),
                        "said": str(said or r.get("status"))})
        return out

    def review(self, task_id: str, commit: str, target_revision: str, *, fresh: bool = False) -> list[HostReason]:
        """Why the host's pull request of ``commit`` may not be merged onto ``target_revision`` now ([]: nothing speaks against it)."""
        key = (task_id, commit, target_revision)
        held = self._seen.get(key)
        if held is not None and not fresh and time.monotonic() - held[0] < self.poll_s:
            return list(held[1])
        try:
            out = self._review(task_id, commit, target_revision)
        except Unavailable as e:                       # an outage too: nothing is known, so nothing is merged
            out = [HostReason("HOST_UNREACHABLE", f"the repository host's answer is missing: {e.detail}")]
        self._seen = {k: v for k, v in self._seen.items() if k[0] != task_id} | {key: (time.monotonic(), out)}
        return list(out)

    def _review(self, task_id: str, commit: str, target_revision: str) -> list[HostReason]:
        if why := self.unsettled(task_id):
            return [HostReason("HOST_PR_MISSING", f"the pull request is not settled: {why}")]
        rec, _v = self._record(task_id)
        pr = self._find(task_id, rec)
        if pr is None:
            return [HostReason("HOST_PR_MISSING", f"task {task_id} has no pull request on the host yet")]
        n = int(pr["number"])
        if pr.get("state") != "open":
            how = "merged outside the harness" if pr.get("merged_at") else "closed without a merge: a person said no on the host"
            return [HostReason("HOST_PR_CLOSED", f"pull request {n} was {how}")]
        E: list[HostReason] = []
        head, base, shown = (pr.get("head") or {}).get("sha"), pr.get("base") or {}, self._shown(rec, commit)
        if head != shown:
            E.append(HostReason("HOST_HEAD_MOVED", f"pull request {n} is at {str(head)[:12]}, not at the verified candidate {shown[:12]}"))
        if base.get("ref") != self.config.release_branch:
            E.append(HostReason("HOST_HEAD_MOVED", f"pull request {n} goes to {str(base.get('ref'))[:80]!r}, not to {self.config.release_branch!r}"))
        if pr.get("draft"):
            E.append(HostReason("HOST_APPROVAL_MISSING", f"pull request {n} is a draft: somebody has to mark it as ready"))
        live = self._remote_head(self.config.release_branch)
        if live != target_revision:
            E.append(HostReason("HOST_BEHIND", f"{self.config.release_branch} on the host is at {str(live)[:12]}, the merge was tested on "
                                               f"{target_revision[:12]}: integrate and verify again"))
        elif not (self._merge_of(shown, target_revision, commit) if shown != commit else self.mirror.is_ancestor(target_revision, commit)):
            E.append(HostReason("HOST_BEHIND", f"candidate {shown[:12]} does not contain {self.config.release_branch} at {target_revision[:12]}: "
                                               "its branch has to be brought up to date and verified again"))
        if pr.get("mergeable") is False:
            E.append(HostReason("HOST_CONFLICT", f"the host finds a conflict in pull request {n}"))
        if not self.mirror.is_commit(shown):
            return E                                       # behind (above): the commit is gone here, the next integration makes a new one
        E += self._automation(shown)
        E += [HostReason("HOST_PROTECTION", f"branch protection of {self.config.release_branch}: {p}. The repository's owner sets it under "
                                            f"https://github.com/{self.config.repository}/settings/branches")
              for p in self.branch_protection(self.config.release_branch)["problems"]]
        for c in self.ci_evidence(shown):
            if c["outcome"] != "PASS":
                code = "HOST_CHECK_FAILED" if c["outcome"] == "FAIL" else "HOST_CHECK_UNDECIDED" if c["state"] == "DONE" else "HOST_CHECK_WAITING"
                E.append(HostReason(code, f"check {c['check']!r} on {shown[:12]}: {c['said']}"))
        return E + self._approvals(n, shown, target_revision)

    def _approvals(self, number: int, commit: str, target_revision: str) -> list[HostReason]:
        """The code owners' approval of this commit, by a person with write access who is not the harness. Which commit an approval is for is what
        the host says: GitHub carries it over to a newer head that makes the same change, as after bringing the branch up to date."""
        last: dict[str, Mapping[str, Any]] = {}
        for r in self.client.listing(f"/repos/{self.config.repository}/pulls/{number}/reviews"):      # oldest first
            who = _login(r.get("user"))
            if who and r.get("state") in ("APPROVED", "CHANGES_REQUESTED", "DISMISSED"):       # a comment takes nothing back
                last[who.casefold()] = r
        people = {_login(r["user"]): r for r in last.values() if r["state"] != "DISMISSED" and (r["user"] or {}).get("type") != "Bot"
                  and not _same(_login(r["user"]), self.config.harness_login)}
        people = {w: r for w, r in people.items() if permission_of(self.client, self.config.repository, w) in WRITERS}
        E = [HostReason("HOST_CHANGES_REQUESTED", f"{w} asked for changes in pull request {number}")
             for w, r in sorted(people.items()) if r["state"] == "CHANGES_REQUESTED"]
        yes = sorted(w for w, r in people.items() if r["state"] == "APPROVED" and r.get("commit_id") == commit)
        owners = code_owners.read(self.mirror.file_reader(target_revision))
        if owners.problems:
            return E + [HostReason("HOST_OWNERS_UNREADABLE", f"{p}: the file's owner corrects it") for p in owners.problems[:5]]
        if owners.path is None:
            return E + [HostReason("HOST_OWNERS_UNREADABLE", f"{self.config.release_branch} has no CODEOWNERS file: nobody is named who approves")]
        for rule, paths in owners.wanted(self.mirror.changed_paths(target_revision, commit)).items():
            if not any(self._owns(w, o) for o in rule.owners for w in yes):
                E.append(HostReason("HOST_APPROVAL_MISSING", f"pull request {number} waits for the approval of {commit[:12]} by one of "
                                                             f"{', '.join(rule.owners)} (for {', '.join(paths[:3])}{' and more' if len(paths) > 3 else ''}): "
                                                             f"https://github.com/{self.config.repository}/pull/{number}/files"))
        if not yes and not E:
            E.append(HostReason("HOST_APPROVAL_MISSING", f"pull request {number} waits for the approval of {commit[:12]} by a person with write access: "
                                                         f"https://github.com/{self.config.repository}/pull/{number}/files"))
        return E

    def _owns(self, login: str, owner: str) -> bool:
        if not owner.startswith("@"):
            return False                                   # a mail address: the host does not tell whose it is
        if "/" not in owner:
            return _same(login, owner[1:])
        org, team = owner[1:].split("/", 1)
        got = self.client.get(f"/orgs/{org}/teams/{team}/memberships/{login}")
        return got.status == 200 and isinstance(got.body, Mapping) and got.body.get("state") == "active"

    # ------------------------------------------------------------------ the executor's target
    def _binding(self, intent: Mapping[str, Any]) -> dict[str, Any]:
        b = dict(intent.get("params") or {})
        if intent.get("kind") != MERGE_INTENT or b.get("target_branch") != self.config.release_branch or intent.get("project_id") != self.project_id:
            raise ValidationError("not a merge onto this repository's release branch for this project")
        return b

    def perform(self, intent: Mapping[str, Any], *, idempotency_key: str) -> Mapping[str, Any]:
        if intent.get("kind") == TICKET_INTENT:
            return self._make(self._write_binding(intent))
        b = self._binding(intent)
        self._known()
        branch, rev, cand, tree = b["target_branch"], b["target_revision"], b["commit"], b["tree"]
        if self.mirror.head(branch) != rev:
            raise Conflict(f"target branch {branch} moved since authorisation")
        if self.mirror.merge_tree(rev, cand).tree != tree:
            raise Conflict("Git's merge of the bound commits is not the tested tree")
        E = self.review(b["task"], cand, rev, fresh=True)
        if E:
            raise PolicyDenied("the host's conditions for this merge do not hold", issues=E)
        rec = self._record(b["task"])[0]
        n = int(self._find(b["task"], rec)["number"])
        got = self.client.request("PUT", f"/repos/{self.config.repository}/pulls/{n}/merge", {
            "sha": self._shown(rec, cand), "merge_method": "merge", "commit_title": f"Merge {cand[:12]} into {branch}",
            "commit_message": f"{TRAILER}: {idempotency_key}"})
        if got.status != 200 or not isinstance(got.body, Mapping) or got.body.get("merged") is not True:
            raise Conflict(f"the host did not merge pull request {n}: {got.message}")
        seen, detail = self._reconcile(b, idempotency_key)
        if seen != "PRESENT":
            raise Conflict(f"the host's merge of pull request {n} is not the authorised one: {detail}")
        return {"merge_commit": detail["merge_commit"], "tree": detail["tree"], "head": detail["merge_commit"], "pull_request": n}

    def observe(self, intent: Mapping[str, Any]) -> tuple[str, Mapping[str, Any]]:
        if intent.get("kind") == TICKET_INTENT:
            return self._look(self._write_binding(intent))
        b = self._binding(intent)
        self._known()
        seen, detail = self._reconcile(b, intent["idempotency_key"])
        if seen != "ABSENT":
            return seen, detail
        rec = self._record(b["task"])[0]
        pr = self._find(b["task"], rec)
        if pr is None:
            return "ABSENT", detail
        said = {**detail, "pull_request": int(pr["number"]), "state": pr.get("state"), "pull_request_head": (pr.get("head") or {}).get("sha")}
        return ("ABSENT" if pr.get("state") == "open" and said["pull_request_head"] == self._shown(rec, b["commit"]) else "DIFFERENT"), said

    def _reconcile(self, b: Mapping[str, Any], intent_id: str) -> tuple[str, dict[str, Any]]:
        """The merge of ``intent_id`` on the host's branch, and the mirror's half of it. Every step finds what an earlier try left: the
        provenance record is written once, the branch moves only from the authorised revision."""
        branch, rev = b["target_branch"], b["target_revision"]
        head = self._fetch(branch)
        self._known()                                          # after the look: what it brought is this repository's, or nothing is confirmed and nothing moves here
        if head is None:
            return "DIFFERENT", {"head": None}
        if not self.mirror.is_ancestor(rev, head):
            return "DIFFERENT", {"head": head, "reason": f"the host's {branch} no longer contains {rev[:12]}"}
        mc = self._merged(head, rev, intent_id)
        if mc is None:
            return "ABSENT", {"head": head}
        tree, parents = self.mirror.tree_of(mc), self.mirror.parents_of(mc)
        said = {"merge_commit": mc, "tree": tree, "head": head}
        second = parents[1] if len(parents) == 2 and parents[0] == rev else None
        if tree != b["tree"] or second is None or not (second == b["commit"] or self._merge_of(second, rev, b["commit"])):
            return "DIFFERENT", {**said, "parents": parents}
        src = self.source
        with self._lock:
            if self.mirror.head(branch) == rev:
                if not [r for r in src.log.find(src.repo, branch, mc) if r.get("old") == rev]:
                    src.log.record(project_id=src.project_id, repo=src.repo, branch=branch, old=rev, new=mc, tree=tree, parents=parents,
                                   merge_request=b["merge_request"], intent_id=intent_id, gate_evidence=b["evidence"], actor=dict(CONTROLLER),
                                   at=src.clock(), candidate=b["commit"], policy_version=b.get("policy_version"), task=b["task"],
                                   integration=b.get("integration"))
                guarded_update(src.guard, self.mirror.update_branch, repo=src.repo, branch=branch, new=mc, expected_old=rev)
            elif not self.mirror.is_ancestor(mc, self.mirror.head(branch)):
                raise Conflict(f"the controller's {branch} moved elsewhere while {mc[:12]} was merged on the host")
        rec, version = self._record(b["task"])
        if rec and rec.get("merge_commit") != mc:
            self._put(b["task"], {**rec, "merge_commit": mc, "intent": intent_id}, version, f"merged:{mc}")
        return "PRESENT", said

    def adopt(self) -> str:
        """Which repository it is (`bind`), and the first copy of its release branch in an empty mirror. A mirror that has the branch keeps it: later changes come by refresh()."""
        self.bind()
        branch = self.config.release_branch
        here = self.mirror.head(branch)
        if here is not None:
            return here
        there = self._fetch(branch)
        self._known()
        if there is None:
            raise Conflict(f"{self.config.repository} has no branch {branch}")
        self._git("update-ref", f"refs/heads/{branch}", there, "0" * 40)
        return there

    def refresh(self) -> dict[str, Any]:
        """Commits that others put on the release branch, brought into the mirror (the integration controller then names them as outside
        commits). A merge of the harness that is still being settled stays with its intent; a rewritten history is told, never followed."""
        branch = self.config.release_branch
        here = self.mirror.head(branch)
        with self.engine.store.read() as u:
            open_ = [p.entity_id for p in u.projections.list("side_effect_intent") if p.data.get("kind") == MERGE_INTENT
                     and p.data.get("project_id") == self.project_id and p.state in ("INTENDED", "EXECUTING", "UNKNOWN", "MISMATCH")]
        if open_:
            return {"action": "WAITING", "reason": f"merge intent {open_[0]} is not settled"}
        there = self._fetch(branch)
        if there == here:
            return {"action": "CURRENT", "head": here}
        if there is None or here is None or not self.mirror.is_ancestor(here, there):
            return {"action": "REWRITTEN", "reason": f"{branch} on the host ({str(there)[:12]}) does not continue the harness's ({str(here)[:12]}): "
                                                     "somebody rewrote or removed it; the owner decides"}
        self._known()                                          # nobody's commits but this repository's are taken in
        self.mirror.update_branch(branch, there, here)
        return {"action": "OUTSIDE_COMMITS", "from": here, "head": there}


# ---------------------------------------------------------------------------------------------- issue tracker

_HIDDEN = re.compile(r"<!--.*?(?:-->|\Z)", re.S)
_UNSEEN = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\U000e0000-\U000e007f]")
EVENTS: Mapping[str, str] = {
    "REQUEST_RECORDED": "Recorded as request `{request}`. A person of the project decides whether it is accepted. "
                        "Parts of the text that this page does not show and that were left out: {hidden}.",
    "REQUEST_ACCEPTED": "Request `{request}` was accepted. Work on it has started.",
    "PULL_REQUEST_OPENED": "Task `{task}`: pull request {url}",
    "MERGED": "Task `{task}`: pull request {url} was merged as `{commit}`."}
_FACT = re.compile(r"[A-Za-z0-9_.:/#-]{1,300}\Z")


def shown_text(text: str) -> tuple[str, int]:
    """What a reader of the issue sees, and how many hidden parts were left out: HTML comments and characters without a shape. The person who
    accepts the request and the agent that works on it read the same words."""
    out, a = _HIDDEN.subn("", text.replace("\r\n", "\n"))
    out, b = _UNSEEN.subn("", out)
    return out.strip(), a + b


def host_identity(client: RestClient, repository: str) -> dict[str, Any]:
    """The name and the number that the host itself has for this repository now. The number never changes and is never given to another one."""
    got = client.get(f"/repos/{repository}")
    b = got.body if got.status == 200 and isinstance(got.body, Mapping) else {}
    if type(b.get("id")) is not int or not isinstance(b.get("full_name"), str):
        raise Unavailable(f"the host does not say which repository {repository} is: {got.message}")
    return {"name": b["full_name"], "number": b["id"]}


def moved(client: RestClient, repository: str, number: int) -> str | None:
    """Why the name does not lead to the repository of this number any more, or None."""
    said = host_identity(client, repository)
    if said["number"] != number or not _same(said["name"], repository):
        return f"{repository} on the host is now {said['name']}, number {said['number']}, not number {number}"
    return None


class IssueTrackerAdapter:
    """S3.1.2. The executor's TICKET target, plus issue intake, for one project and one repository's issues."""

    STORY = "S3.1.2"

    def __init__(self, config: TrackerConfig, credentials: RestClient, *, engine: Any, project_id: str) -> None:
        self.config, self.client, self.engine, self.project_id = config, credentials, engine, project_id

    # ------------------------------------------------------------------ which repository it is (CR-0120 points 3 and 5)
    def _identity(self) -> tuple[Any, int | None]:
        """The record of the tracker's repository, and the number the project's code host has for the same repository."""
        with self.engine.store.read() as u:
            mine = u.projections.get(f"record:{REPOSITORY_HOST}", stable_id(REPOSITORY_HOST, self.project_id, "issues"))
            code = u.projections.get(f"record:{REPOSITORY_HOST}", self.project_id)
        return mine, code.data["number"] if code is not None and _same(str(code.data["name"]), self.config.project_key) else None

    def bind(self) -> None:
        """The repository whose issues these are, recorded once with the host's own number for it, before anything is taken from it."""
        mine, code = self._identity()
        if mine is None:
            said = host_identity(self.client, self.config.project_key)
            if not _same(said["name"], self.config.project_key):
                raise PolicyDenied(f"{self.config.project_key} is now called {said['name']}: the configuration names another repository")
            self.engine.put_record(REPOSITORY_HOST, stable_id(REPOSITORY_HOST, self.project_id, "issues"), {"host": self.config.tracker, **said, "issues": True},
                                   project_id=self.project_id, actor=dict(ISSUE_TRACKER), idempotency_key="bound", expected_version=0)
            mine, code = self._identity()
        if why := self._identity_refusal(mine, code):
            raise PolicyDenied(why)

    def _identity_refusal(self, mine: Any, code: int | None) -> str | None:
        if mine is None:
            return f"no repository is recorded for the issues of project {self.project_id}"
        if not _same(str(mine.data["name"]), self.config.project_key):
            return f"the issues of project {self.project_id} are those of {mine.data['name']}, not of {self.config.project_key}"
        if code not in (None, mine.data["number"]):
            return f"the project's code is in repository number {code}, its issues are recorded for number {mine.data['number']}"
        return None

    def _known(self) -> None:
        """Asked before every comment and before every look for one: the name still leads to the recorded repository."""
        mine, code = self._identity()
        if why := self._identity_refusal(mine, code) or moved(self.client, self.config.project_key, mine.data["number"]):
            raise PolicyDenied(why)

    # ------------------------------------------------------------------ issue -> request
    @staticmethod
    def _number(issue_key: Any) -> int:
        m = re.fullmatch(r"#?([1-9][0-9]{0,9})", str(issue_key))
        if m is None:
            raise ValidationError(f"{str(issue_key)[:40]!r} is no issue number")
        return int(m.group(1))

    def _issue(self, n: int) -> dict[str, Any]:
        got = self.client.get(f"/repos/{self.config.project_key}/issues/{n}")
        if got.status in (404, 410, 301):
            raise NotFound(f"issue {n} is not in {self.config.project_key}")
        if got.status != 200 or not isinstance(got.body, Mapping):
            raise Unavailable(f"the tracker does not show issue {n}: {got.message}")
        return dict(got.body)

    def _marked_by(self, n: int) -> str | None:
        """Who set the intake label last, when that person may triage issues. A label that an issue form sets for its author proves nothing."""
        who = None
        for e in self.client.listing(f"/repos/{self.config.project_key}/issues/{n}/events"):
            if (e.get("label") or {}).get("name") == self.config.intake_label:
                who = _login(e.get("actor")) if e.get("event") == "labeled" else None if e.get("event") == "unlabeled" else who
        return who if who and permission_of(self.client, self.config.project_key, who) in TRIAGERS else None

    def _requests(self, n: int | None = None) -> list[Any]:
        with self.engine.store.read() as u:
            rows = [p for p in u.projections.list("record:project_request") if p.data.get("project_id") == self.project_id]
        rows = [p for p in rows if (src := thaw(p.data).get("source") or {}).get("kind") == "ISSUE"
                and _same(str(src.get("repository")), self.config.project_key) and (n is None or src.get("number") == n)]
        return sorted(rows, key=lambda p: (thaw(p.data)["source"]["number"], thaw(p.data)["source"]["revision"]))

    def import_issue(self, issue_key: str) -> Mapping[str, Any]:
        """The issue as a SUBMITTED PROJECT_REQUEST: {request, created, number, status}. The same text gives the same request; an issue that was
        edited gives a new one, and the earlier one, while nobody accepted it, is SUPERSEDED."""
        n = self._number(issue_key)
        self.bind()
        it = self._issue(n)
        if it.get("pull_request"):
            raise ValidationError(f"number {n} is a pull request, not an issue")
        if it.get("state") != "open":
            raise Conflict(f"issue {n} is closed")
        if self.config.intake_label not in {lb.get("name") if isinstance(lb, Mapping) else lb for lb in it.get("labels") or ()}:
            raise PolicyDenied(f"issue {n} has no label {self.config.intake_label!r}: nobody asked for it to be taken in")
        by = self._marked_by(n)
        if by is None:
            raise PolicyDenied(f"the label {self.config.intake_label!r} of issue {n} was not set by a person with triage rights in "
                               f"{self.config.project_key}")
        title, hid_t = shown_text(str(it.get("title") or ""))
        body, hid_b = shown_text(str(it.get("body") or ""))
        text = " ".join(title.split()) + (f"\n\n{body}" if body else "")
        if not text.strip():
            raise ValidationError(f"issue {n} has no text")
        if len(text) > MAX_ISSUE_TEXT:
            raise ValidationError(f"issue {n} has more than {MAX_ISSUE_TEXT} characters: nothing is cut off silently, so shorten it or attach a file")
        digest = record_digest({"text": text})
        earlier = self._requests(n)
        if earlier and thaw(earlier[-1].data)["source"]["digest"] == digest:
            p = earlier[-1]
            return {"request": p.entity_id, "created": False, "number": n, "status": p.data["status"]}
        rid = stable_id("project_request", self.project_id, self.config.project_key.casefold(), str(n), str(len(earlier) + 1))
        old = [p for p in earlier if p.data.get("status") == "SUBMITTED"]

        def replace(ctx: Any) -> None:
            for p in old:
                ctx.put_entity("record:project_request", p.entity_id, p.state, {**thaw(p.data), "status": "SUPERSEDED", "superseded_by": rid},
                               p.version)
        self.engine.put_record("project_request", rid, {
            "artifact_type": "PROJECT_REQUEST", "project_id": self.project_id, "submitted_by": dict(ISSUE_TRACKER), "status": "SUBMITTED",
            "text": text, "source": {
                "kind": "ISSUE", "repository": self.config.project_key, "number": n, "revision": len(earlier) + 1, "digest": digest,
                "url": f"https://github.com/{self.config.project_key}/issues/{n}", "author": _login(it.get("user"))[:100], "marked_by": by,
                "updated_at": str(it.get("updated_at") or "")[:40], "hidden_parts_removed": hid_t + hid_b}},
            project_id=self.project_id, actor=dict(ISSUE_TRACKER), idempotency_key=f"issue:{digest}", then=replace if old else None)
        return {"request": rid, "created": True, "number": n, "status": "SUBMITTED"}

    def work(self) -> list[dict[str, Any]]:
        """One round: marked issues become requests, and what happened to them is posted. One issue that is refused stops no other."""
        out: list[dict[str, Any]] = []
        try:
            rows = self.client.listing(f"/repos/{self.config.project_key}/issues", query={"state": "open", "labels": self.config.intake_label})
        except Unavailable as e:
            rows = []
            out.append({"action": "TRACKER_WAITING", "reason": e.detail})
        for it in rows:
            if not isinstance(it, Mapping) or it.get("pull_request"):
                continue
            try:
                got = self.import_issue(it.get("number"))
                if got["created"]:
                    out.append({"action": "REQUEST_RECORDED", **got})
            except Outage as e:
                out.append({"action": "TRACKER_WAITING", "issue": it.get("number"), "reason": e.detail})
            except (Conflict, NotFound, PolicyDenied, Unavailable, ValidationError) as e:
                out.append({"action": "ISSUE_REFUSED", "issue": it.get("number"), "reason": e.detail})
        return out + self.report()

    # ------------------------------------------------------------------ links and status
    def _pull_requests(self, requests: Iterable[str]) -> list[dict[str, Any]]:
        want = set(requests)
        with self.engine.store.read() as u:
            rows = [thaw(p.data) for p in u.projections.list(f"record:{PULL_REQUEST}") if p.data.get("project_id") == self.project_id]
        return sorted((r for r in rows if r.get("number") and (r.get("issue") or {}).get("request") in want), key=lambda r: r["number"])

    def links(self, issue_key: str) -> Mapping[str, Sequence[str]]:
        """Issue -> requests -> tasks -> pull requests -> merge commits (AT-FR-IN-02), from the harness's own records."""
        n = self._number(issue_key)
        reqs = [p.entity_id for p in self._requests(n)]
        prs = self._pull_requests(reqs)
        return {"issue": [f"https://github.com/{self.config.project_key}/issues/{n}"], "requests": reqs, "tasks": [r["task"] for r in prs],
                "pull_requests": [r["url"] for r in prs], "merge_commits": [r["merge_commit"] for r in prs if r.get("merge_commit")]}

    def facts(self) -> list[dict[str, Any]]:
        """Every status the issues have earned, from committed records: {issue, event, request, ...}."""
        out = []
        for p in self._requests():
            d = thaw(p.data)
            base = {"issue": d["source"]["number"], "request": p.entity_id}
            if d["status"] == "SUPERSEDED":
                continue
            out.append({**base, "event": "REQUEST_RECORDED", "hidden": d["source"]["hidden_parts_removed"]})
            if d["status"] != "ACCEPTED":
                continue
            out.append({**base, "event": "REQUEST_ACCEPTED"})
            for r in self._pull_requests([p.entity_id]):
                out.append({**base, "event": "PULL_REQUEST_OPENED", "task": r["task"], "url": r["url"]})
                if r.get("merge_commit"):
                    out.append({**base, "event": "MERGED", "task": r["task"], "url": r["url"], "commit": r["merge_commit"]})
        return out

    def report(self) -> list[dict[str, Any]]:
        """A TICKET intent for every fact that has none. A comment the tracker did not take is tried ``MAX_TICKET_TRIES`` times, then told. As long as
        the outcome of a comment is open, no later status of the same request is posted."""
        out: list[dict[str, Any]] = []
        waits: set[str] = set()
        with self.engine.store.read() as u:
            mine = [(p.entity_id, p.state, thaw(p.data)) for p in u.projections.list("side_effect_intent")
                    if p.data.get("kind") == TICKET_INTENT and p.data.get("project_id") == self.project_id]
        for f in self.facts():
            target = ticket_target(self.config.project_key, f)
            had = [(i, s) for i, s, d in mine if d["target"] == target]
            if any(s in OPEN_STATES for _i, s in had):
                waits.add(f["request"])
            if f["request"] in waits or any(s != "ABORTED" for _i, s in had):
                continue
            if len(had) >= MAX_TICKET_TRIES:
                out.append({"action": "TICKET_GIVEN_UP", "issue": f["issue"], "event": f["event"],
                            "reason": f"the tracker did not take this status {len(had)} times"})
                continue
            iid = submit_intent(self.engine, TICKET_INTENT, target, self._params(f), project_id=self.project_id,
                                actor=dict(ISSUE_TRACKER), origin=f"issue-request:{f['request']}",
                                idempotency_key=record_digest({"fact": f, "try": len(had)}))
            waits.add(f["request"])
            out.append({"action": "TICKET", "issue": f["issue"], "event": f["event"], "intent": iid})
        return out

    def _params(self, fact: Mapping[str, Any]) -> dict[str, Any]:
        """What the policy decides about a comment (CR-0120): its kind, its project and its repository stand beside the fact."""
        return {"operation": COMMENT, "project_id": self.project_id, "repository": self.config.project_key, **fact}

    def authorised(self, data: Mapping[str, Any]) -> tuple[bool, str]:
        """I01 for a TICKET intent: its fact still stands in the committed records, word for word."""
        want = thaw(data.get("params") or {})
        ok = any(self._params(f) == want and ticket_target(self.config.project_key, f) == data.get("target")
                 for f in self.facts())
        return ok, "" if ok else "the status this ticket states is not in the committed records"

    # ------------------------------------------------------------------ the executor's target
    def _comment(self, intent: Mapping[str, Any], key: str) -> tuple[int, str]:
        b = dict(intent.get("params") or {})
        if intent.get("kind") != TICKET_INTENT or intent.get("project_id") != self.project_id or b.get("repository") != self.config.project_key \
                or b.get("project_id") != self.project_id or b.get("operation") != COMMENT or b.get("event") not in EVENTS:
            raise ValidationError("not a status for an issue of this project")
        facts = {k: str(v) for k, v in b.items()}
        if bad := [k for k, v in facts.items() if not _FACT.match(v)]:
            raise ValidationError(f"the status holds something else than ids and links: {bad}")
        return self._number(b["issue"]), f"{EVENTS[b['event']].format(**facts)}\n\n<!-- {MARK}: {key} -->"

    def perform(self, intent: Mapping[str, Any], *, idempotency_key: str) -> Mapping[str, Any]:
        n, text = self._comment(intent, idempotency_key)
        self._known()
        got = self.client.request("POST", f"/repos/{self.config.project_key}/issues/{n}/comments", {"body": text})
        if got.status != 201 or not isinstance(got.body, Mapping):
            raise Conflict(f"the tracker did not take the comment on issue {n}: {got.message}")
        self._known()                                          # as with the code host: an answer of another repository confirms nothing
        return {"issue": n, "comment": got.body.get("id"), "external_id": idempotency_key}

    def observe(self, intent: Mapping[str, Any]) -> tuple[str, Mapping[str, Any]]:
        n, text = self._comment(intent, intent["idempotency_key"])
        self._known()
        rows = self.client.listing(f"/repos/{self.config.project_key}/issues/{n}/comments")
        self._known()
        # only the harness's own comment is its own: anybody can write the same mark
        mine = [c for c in rows if _same(_login(c.get("user")), self.config.harness_login)
                and f"{MARK}: {intent['idempotency_key']} " in str(c.get("body") or "")]
        if not mine:
            return "ABSENT", {"issue": n, "comments": len(rows)}
        same = str(mine[0].get("body")).replace("\r\n", "\n").strip() == text
        return ("PRESENT" if same else "DIFFERENT"), {"issue": n, "comment": mine[0].get("id"), "external_id": intent["idempotency_key"]}


def ticket_target(repository: str, fact: Mapping[str, Any]) -> str:
    """One target per status, so that a comment whose outcome is unknown holds up no other."""
    return f"{repository}#{fact['issue']}/{fact['request']}/{fact['event']}" + (f"/{fact['task']}" if fact.get("task") else "")


__all__ = ["BRANCH_PREFIX", "EVENTS", "HOST_REASONS", "HUMAN_WAITS", "HostConfig", "HostReason", "ISSUE_TRACKER", "IssueTrackerAdapter",
           "MERGE_INTENT", "PULL_REQUEST", "REPOSITORY_HOST", "RepositoryHostAdapter", "TICKET_INTENT", "TRAILER", "TrackerConfig", "WRITES", "WRITE_ORIGIN", "permission_of",
           "pull_request_id", "shown_text", "ticket_target"]
