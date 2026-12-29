"""Repository host adapter over a real Git repository (S1.17.1, S1.17.12; LLD C03.10, C03.13).

`GitHost` is the integration controller's view of the host: branch heads, the prospective merge tree of (target
revision, candidate) computed by Git itself (`git merge-tree --write-tree`), merge commits and compare-and-swap branch
updates. `MergeAdapter` is the side-effect executor's MERGE target (asmh.core TargetAdapter): `perform` writes the
merge commit for the authorised tree with the intent trailer and moves the branch only if it still points at the
authorised revision; `observe` tells the reconciler whether that merge is on the branch (PRESENT), absent, or
different. Only the executor holds this adapter; agents never do.

SLSA source track (workstream B, S1.17.10): `perform` first writes the source provenance record of the new revision
(B's `SourceProvenanceLog.record`, as the integration controller, naming the gate evidence the merge was authorised
on) and then moves the branch only through B's `guarded_update(ProtectedBranchGuard)`, which refuses a protected
branch update without a matching controller-written record, a non-fast-forward move, or a record that does not
describe the pushed commit. `SourceTrack` carries those parts; the adapter refuses to exist without one.

A bare repository on the controller's host is the phase 1 host. A remote host (GitHub) needs the same five operations
through its API and is phase 4 work (SLSA source track L3).
"""
from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import AGENT_GIT_ENV, Conflict, ValidationError, agent_repository, extract_tree, read_blobs, tree_archive
from asmh.repo.api import git_text
from asmh.security.api import INTEGRATION_CONTROLLER, ProtectedBranchGuard, SourceProvenanceLog, guarded_update

SHA = re.compile(r"^[0-9a-f]{40}\Z")
TRAILER = "ASMH-Merge-Intent"
IDENT = {"GIT_AUTHOR_NAME": "asmh-integration-controller", "GIT_AUTHOR_EMAIL": "integration@asmh.invalid",
         "GIT_COMMITTER_NAME": "asmh-integration-controller", "GIT_COMMITTER_EMAIL": "integration@asmh.invalid"}


def _sha(x: str, what: str) -> str:
    if not isinstance(x, str) or not SHA.match(x):
        raise ValidationError(f"{what} must be a full commit SHA")
    return x


@dataclass(frozen=True)
class MergeTree:
    tree: str | None
    conflicts: tuple[str, ...]


def _names(out: str) -> list[str]:
    """The names of a -z listing. One that is not UTF-8 reads as its escape (:func:`asmh.repo.sources.git_text`), so a record can hold it."""
    return sorted(x for x in out.split("\0") if x)


@dataclass
class GitHost:
    repo: Path

    def _git(self, *args: str, ok=(0,), env: Mapping[str, str] | None = None, stdin: str | None = None):
        e = {"PATH": "/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM": "1", "HOME": "/nonexistent", **(env or {})}
        r = subprocess.run(["git", "-C", str(self.repo), *args], capture_output=True, timeout=120, env=e,
                           input=None if stdin is None else stdin.encode())
        r.stdout, r.stderr = git_text(r.stdout), git_text(r.stderr)          # names and messages in the bytes they have
        if r.returncode not in ok:
            raise ValidationError(f"git {args[0]} failed: {r.stderr[:300]}")
        return r

    def head(self, branch: str) -> str | None:
        r = self._git("rev-parse", "--verify", "-q", f"refs/heads/{branch}^{{commit}}", ok=(0, 1))
        return r.stdout.strip() or None

    def is_commit(self, sha: str) -> bool:
        return SHA.match(sha or "") is not None and \
            self._git("cat-file", "-t", sha, ok=(0, 128)).stdout.strip() == "commit"

    def tree_of(self, commit: str) -> str:
        return self._git("rev-parse", f"{_sha(commit, 'commit')}^{{tree}}").stdout.strip()

    def merge_tree(self, target_revision: str, candidate: str) -> MergeTree:
        """Git's own merge of the two commits (no working tree, no refs changed). Conflicts -> tree None."""
        r = self._git("merge-tree", "--write-tree", "--name-only", "--no-messages", "-z",      # -z: names unquoted
                      _sha(target_revision, "target revision"), _sha(candidate, "candidate"), ok=(0, 1))
        lines = r.stdout.split("\0")
        if r.returncode == 1:
            return MergeTree(None, tuple(sorted({x for x in lines[1:] if x})) or ("unknown",))
        return MergeTree(lines[0].strip(), ())

    def commit_tree(self, tree: str, parents: list[str], message: str) -> str:
        args = ["commit-tree", tree]
        for p in parents:
            args += ["-p", _sha(p, "parent")]
        env = dict(IDENT, GIT_AUTHOR_DATE="1970-01-01T00:00:00Z", GIT_COMMITTER_DATE="1970-01-01T00:00:00Z")
        return self._git(*args, env=env, stdin=message).stdout.strip()

    def branch_name_ok(self, branch: str) -> bool:
        """Git's own branch-name rules (check-ref-format --branch), never an option-like name."""
        return isinstance(branch, str) and bool(branch) and not branch.startswith("-") and \
            self._git("check-ref-format", "--branch", branch, ok=(0, 1, 128)).returncode == 0

    def fetch_commit(self, source: Path | str, sha: str, branch: str) -> dict:
        """Bring exactly the commit ``sha`` from the builder's workspace repository ``source`` into this host as the NEW
        branch ``branch`` (refs/heads/<branch>). Only that object graph is fetched (no tags, no other refs, no
        FETCH_HEAD); the source repository's own configuration and hooks never apply (P0A-04). Refused
        when the source does not have the commit, when what arrived is not exactly ``sha``, or when the branch already
        exists at another commit (a branch already at ``sha`` is left as it is). Returns {branch, commit, created}."""
        sha = _sha(sha, "requested commit")
        if self._git("check-ref-format", "--branch", branch, ok=(0, 1, 128)).returncode != 0 or branch.startswith("-"):
            raise ValidationError(f"{branch!r} is not a valid branch name")
        ref = f"refs/heads/{branch}"
        cur = self.head(branch)
        if cur is not None:
            if cur != sha:
                raise Conflict(f"branch {branch} already exists at {cur[:12]}, not the requested {sha[:12]}")
            return {"branch": branch, "commit": sha, "created": False}
        src = Path(source)
        if not src.is_dir():
            raise ValidationError("the candidate source is not a repository path")
        with agent_repository(src.resolve()) as own:
            if own.run("cat-file", "-e", f"{sha}^{{commit}}").returncode != 0:    # an object the host already holds never counts
                raise ValidationError(f"the candidate source does not provide commit {sha[:12]}")
            upload = "git -c uploadpack.allowAnySHA1InWant=false upload-pack"
            r = self._git("fetch", "--no-tags", "--no-write-fetch-head", "--no-recurse-submodules", "--upload-pack", upload,
                          "--", str(own.dir), sha, ok=(0, 1, 128), env=AGENT_GIT_ENV)
        if r.returncode != 0 or not self.is_commit(sha):
            raise ValidationError(f"the candidate source does not provide commit {sha[:12]}: {r.stderr[:200]}")
        made = self._git("update-ref", ref, sha, "0" * 40, ok=(0, 1, 128))     # create only: never moves a branch
        if made.returncode != 0 or self.head(branch) != sha:
            raise Conflict(f"branch {branch} could not be created at {sha[:12]} (created concurrently?)")
        return {"branch": branch, "commit": sha, "created": True}

    def update_branch(self, branch: str, new: str, expected_old: str) -> None:
        """Compare-and-swap: refuses unless the branch still points at `expected_old`."""
        r = self._git("update-ref", f"refs/heads/{branch}", _sha(new, "new head"), _sha(expected_old, "old head"),
                      ok=(0, 1, 128))
        if r.returncode != 0:
            raise Conflict(f"branch {branch} moved; merge refused (expected {expected_old})")

    def parents_of(self, commit: str) -> list[str]:
        out = self._git("rev-list", "--parents", "-n", "1", _sha(commit, "commit")).stdout.split()
        return out[1:]

    def changed_paths(self, target_revision: str, candidate: str) -> list[str]:
        """Paths the candidate changed since its merge base with the target revision (what a merge would bring in)."""
        base = self.merge_base(target_revision, candidate)
        out = self._git("diff", "--name-only", "--no-renames", "-z", base, candidate).stdout
        return _names(out)

    def file_reader(self, treeish: str) -> Callable[[str], bytes | None]:
        """path -> its content in the commit or tree `treeish` (None: no file there)."""
        sha = _sha(treeish, "commit or tree")

        def read(path: str) -> bytes | None:
            r = subprocess.run(["git", "-C", str(self.repo), "cat-file", "blob", f"{sha}:{path}"], capture_output=True, timeout=120,
                               env={"PATH": "/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM": "1", "HOME": "/nonexistent"})
            return r.stdout if r.returncode == 0 else None
        return read

    def tree_paths(self, tree: str) -> list[str]:
        """Every file path in ``tree`` (the exact merge tree), recursively."""
        out = self._git("ls-tree", "-r", "-z", "--name-only", _sha(tree, "tree")).stdout
        return _names(out)

    def merge_base(self, target_revision: str, candidate: str) -> str:
        return self._git("merge-base", _sha(target_revision, "target revision"), _sha(candidate, "candidate")).stdout.strip()

    def entries(self, commit: str) -> dict[str, tuple[str, str]]:
        """{path: (mode, object id)} of every file, link and submodule of ``commit``."""
        out = self._git("ls-tree", "-r", "-z", _sha(commit, "commit")).stdout
        rows = (x.split("\t", 1) for x in out.split("\0") if x)
        return {path: (meta.split()[0], meta.split()[2]) for meta, path in rows}

    def blobs(self, oids: Iterable[str]) -> dict[str, bytes]:
        """The content of the blobs, each checked against its id."""
        return read_blobs(self.repo, oids)

    def regular_files(self, commit: str) -> dict[str, str]:
        """{path: blob id} of every regular file of ``commit`` (no links, no submodules)."""
        out = self._git("ls-tree", "-r", "-z", _sha(commit, "commit")).stdout
        rows = (x.split("\t", 1) for x in out.split("\0") if x)
        return {path: meta.split()[2] for meta, path in rows if meta.startswith("100")}

    def paths_in_history(self, commit: str) -> set[str]:
        """Every path that ``commit`` or a commit before it touched, on every line of its history."""
        out = self._git("log", "--format=", "--name-only", "--no-renames", "-m", "--root", "-z", _sha(commit, "commit")).stdout
        return {p.lstrip("\n") for p in out.split("\0")} - {""}

    def export_tree(self, tree: str, dest: Path, *, outside: bool = True) -> Path:
        """Write the files of ``tree`` (the exact merge tree) into ``dest`` (new or empty directory) for a check that
        reads a directory, such as B's dependency merge check. Checkpoint 22 FEVALS-01: the exact tree
        (asmh.core.api.tree_archive: ls-tree and hashed blobs), never ``git archive``, which obeys the candidate's
        own .gitattributes (an export-ignored manifest would be missing here while tree_paths lists it); extraction
        with the tar ``data`` filter (no absolute paths, no device files); a link out of ``dest`` refuses the export, or is left out with ``outside=False``."""
        dest = Path(dest)
        dest.mkdir(parents=True, exist_ok=True)
        if any(dest.iterdir()):
            raise ValidationError(f"export target {dest} is not empty")
        data, _tree, _paths = tree_archive(self.repo, _sha(tree, "tree"))
        extract_tree(data, dest, outside=outside)
        return dest

    def is_ancestor(self, a: str, b: str) -> bool:
        return self._git("merge-base", "--is-ancestor", a, b, ok=(0, 1)).returncode == 0

    def trailer(self, commit: str) -> str | None:
        msg = self._git("log", "-1", "--format=%B", commit).stdout
        m = re.search(rf"^{TRAILER}: (\S+)\r?$", msg, re.M)
        return m.group(1) if m else None

    def merge_commit_for(self, branch: str, intent_id: str, depth: int = 200) -> str | None:
        """The commit on `branch` (first-parent history) whose trailer names `intent_id`."""
        h = self.head(branch)
        if not h:
            return None
        out = self._git("log", "--first-parent", f"-{depth}", "--format=%H%x00%B%x01", h).stdout
        for rec in out.split("\x01"):
            sha, _, body = rec.strip("\n").partition("\x00")
            if re.search(rf"^{TRAILER}: {re.escape(intent_id)}\r?$", body, re.M):
                return sha.strip()
        return None


@dataclass(frozen=True)
class SourceTrack:
    """B's source provenance log and protected-branch guard for one repository, as the integration controller."""
    log: SourceProvenanceLog
    guard: ProtectedBranchGuard
    project_id: str
    repo: str
    clock: Callable[[], str]                     # -> RFC 3339 time of the record

    @classmethod
    def for_host(cls, host: "GitHost", engine: Any, *, project_id: str, repo: str, protected: Any,
                 clock: Callable[[], str]) -> "SourceTrack":
        log = SourceProvenanceLog(engine)
        guard = ProtectedBranchGuard(log, protected, is_ancestor=host.is_ancestor, parents_of=host.parents_of,
                                     tree_of=host.tree_of)
        return cls(log, guard, project_id, repo, clock)


class MergeAdapter:
    """MERGE target of the side-effect executor. Params = the controller's merge binding."""

    def __init__(self, host: GitHost, *, source: SourceTrack):
        if not isinstance(source, SourceTrack):
            raise ValidationError("the MERGE adapter needs the source track (provenance + protected-branch guard)")
        self.host, self.source = host, source

    def perform(self, intent: Mapping[str, Any], *, idempotency_key: str) -> Mapping[str, Any]:
        b = intent["params"]
        branch, rev, cand, tree = b["target_branch"], b["target_revision"], b["commit"], b["tree"]
        if self.host.head(branch) != rev:
            raise Conflict(f"target branch {branch} moved since authorisation")
        if self.host.merge_tree(rev, cand).tree != tree:
            raise Conflict("Git's merge of the bound commits is not the tested tree")
        msg = f"Merge {cand[:12]} into {branch}\n\n{TRAILER}: {idempotency_key}\n"
        mc = self.host.commit_tree(tree, [rev, cand], msg)
        src = self.source
        if not [r for r in src.log.find(src.repo, branch, mc) if r.get("old") == rev]:   # a retry reuses the record
            src.log.record(project_id=src.project_id, repo=src.repo, branch=branch, old=rev, new=mc, tree=tree,
                           parents=[rev, cand], merge_request=b["merge_request"], intent_id=idempotency_key,
                           gate_evidence=b["evidence"], actor={"id": INTEGRATION_CONTROLLER, "kind": "service"},
                           at=src.clock(), candidate=cand, policy_version=b.get("policy_version"), task=b.get("task"),
                           integration=b.get("integration"))
        guarded_update(src.guard, self.host.update_branch, repo=src.repo, branch=branch, new=mc, expected_old=rev)
        return {"merge_commit": mc, "tree": self.host.tree_of(mc), "head": mc}

    def observe(self, intent: Mapping[str, Any]) -> tuple[str, Mapping[str, Any]]:
        b = intent["params"]
        mc = self.host.merge_commit_for(b["target_branch"], intent["idempotency_key"])
        if mc is None:
            head = self.host.head(b["target_branch"])
            return ("ABSENT", {"head": head}) if head == b["target_revision"] else ("DIFFERENT", {"head": head})
        tree = self.host.tree_of(mc)
        return ("PRESENT" if tree == b["tree"] else "DIFFERENT"), {"merge_commit": mc, "tree": tree}


def init_bare(path: Path) -> GitHost:
    """A fresh bare repository as host (tests, local deployments)."""
    path.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(path)], check=True, capture_output=True)
    return GitHost(path)
