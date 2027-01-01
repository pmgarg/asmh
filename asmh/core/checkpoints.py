"""Checkpoints with shadow Git refs and last-good tagging (S1.3.1; LLD C02.4; FR-CP-04, FR-VR-09).

A checkpoint captures a run (or a verifying task's verification job) at one point:

  {scope RUN|VERIFICATION, run_id, task_id, seq, workspace_commit, workspace_snapshot_digest, context_bundle_digest,
   budget_snapshot, event_seq, run_version, task_version, adapter_resume_token?, verification?, bundle_only?}

* The builder workspace (a Git work tree) is committed to the shadow ref `refs/asmh/checkpoints/<run>/<seq>` with
  Git plumbing and a private index: tracked, modified and untracked files are all captured (the shell side effects a
  tool log would miss, P04 §2.5.2), and the work tree, HEAD, branches and the real index are never touched.
  `workspace_snapshot_digest` is a sha256 over the sorted (path, mode, blob) listing of the committed tree, so a
  restore can be checked against it independently of Git's own hashing.
* The record is `record:checkpoint` (event-sourced; `rebuild` reproduces it) and, in the same transaction, the run's
  `checkpoint_seq` is advanced (K5 execution-run field; RESTART runs start from it, A01).
* `checkpoint_current` (K2 T07 guard): a RUN checkpoint of the task's current run (from RUNNING) or a VERIFICATION
  checkpoint of the task (from VERIFYING) whose recorded task and run versions are the current ones, i.e. nothing
  changed the task or its run after the checkpoint was written ("written at the current event sequence").
* `tag_last_good` (K2 outbox effect checkpoint.tag_last_good, T12): a RUN checkpoint of the verified (current) run,
  whose tree is the verified candidate's (Fcore-03), becomes `refs/asmh/last-good/<task>`, recorded as
  `record:last_good`. A non-build task settled empty whose verified run has no work tree records
  `{tagged: False, outcome: NO_WORK_TREE}` instead (a deterministic outcome, never a retried error). `restore` materialises a checkpoint (or the last-good
  one) into an empty directory and refuses it unless the restored files match the recorded digest (FR-VR-09).
* `tag_start` (CR-0026 addendum): the START checkpoint of a task that regressed against the verified tree it started
  from: a RUN checkpoint of its regressing run on its only dependency's last-good tree (`start_of`), which the
  scheduler restores on the REGRESSION repair (asmh.sched.task_effects). Checkpoint 27 (CP26-05): it is recorded only
  from the tree the task was leased on (its `record:start_tree` names the same digest), and also, for a regression
  that was held because no restore could be recorded (the failure route's T10), once the owner reopened it (READY:
  the scheduler's lease step records it; the lease is refused until it exists).
* `record_start_tree` (checkpoint 27, CP26-05): `record:start_tree <task id>`, the tree the task was LEASED on: a
  snapshot (shadow ref `refs/asmh/start/<task>`) of the work tree of the run its FIRST T03 created, taken in the
  scheduler's lease step while the task is still LEASED (before the run starts: nothing of the builder is in it),
  written once by C02.checkpoints. The start baseline of a regression (asmh.verify.regression start_history) is used
  only when that tree is the dependency's verified tree. CR-0030: the record also names the Git `tree` of the snapshot
  and, when the work tree is a clean checkout of a `record:verified_baseline` merge commit of the project (HEAD is the
  baseline's commit, the snapshot's tree is its tree; the record written once by the integration controller, sequence
  >= 1), that `verified_baseline` {id, commit, tree, sequence}: the verified integration baseline the task was checked
  out from (asmh.verify.regression integration_history). `tag_start(task, verified_baseline=<id>)` records the
  START checkpoint of a regression against it from the start tree itself.
"""
from __future__ import annotations

import hashlib
import os
import re
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

from asmh.core import workdirs
from asmh.core.agent_repo import agent_repository
from asmh.core.handback import close_again, open_to_owner
from asmh.core.frozen import thaw
from asmh.core.gittree import TreeRefused
from asmh.core.interfaces import Conflict, NotFound, ValidationError
from asmh.core.transitions import GuardContext, ReadView

CHECKPOINT, LAST_GOOD = "checkpoint", "last_good"
START_TREE = "start_tree"                          # checkpoint 27 (CP26-05): the tree a task was leased on (id = task)
BUILD_KINDS = ("IMPLEMENTATION", "REPAIR")         # verified on a candidate commit (C13.2): always a tree to tag
CONTROLLER = {"id": "asmh-checkpoints", "kind": "service"}
# CR-0030: the only writer of record:verified_baseline (D's integration controller; the identity asmh.security.api
# INTEGRATION_CONTROLLER names, the actor of asmh.sched.integration.controller's records)
BASELINE_WRITER = {"id": "asmh-integration-controller", "kind": "service"}
VERIFIED_BASELINE = "verified_baseline"
# checkpoint 23 pass 3 note n-3: the only writer of a non-build task's empty settlement (asmh.verify.flow settle)
SETTLED_BY = "asmh-verification-controller"
_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_GIT_ENV = {"GIT_AUTHOR_NAME": "asmh-checkpoints", "GIT_AUTHOR_EMAIL": "checkpoints@asmh.invalid",
            "GIT_COMMITTER_NAME": "asmh-checkpoints", "GIT_COMMITTER_EMAIL": "checkpoints@asmh.invalid"}


def checkpoint_id(run_or_task: str, seq: int) -> str:
    n = int.from_bytes(hashlib.sha256(f"checkpoint\x1f{run_or_task}\x1f{seq}".encode()).digest()[:17], "big") >> 6
    return "art_" + "".join(_CROCKFORD[(n >> (5 * i)) & 31] for i in reversed(range(26)))


def shadow_ref(run_id: str, seq: int) -> str:
    return f"refs/asmh/checkpoints/{run_id}/{seq}"


def last_good_ref(task_id: str) -> str:
    return f"refs/asmh/last-good/{task_id}"


def start_tree_ref(task_id: str) -> str:
    return f"refs/asmh/start/{task_id}"


def first_lease(engine: Any, project_id: str, task_id: str) -> tuple[int, str] | None:
    """(event seq, run id) of the task's FIRST K2 T03 (the lease it started on) from the hash-chained event log, with
    the run that lease created: the task's ``current_run_id`` written by ``run.create_or_resume`` in the same
    transaction (an effect event whose causation is that T03 event). None: never leased (or no run created)."""
    lease = None
    run_id = None
    # checkpoint 27 cold review (NFR-PF-01): the task's own events (store index events_subject), not the whole log
    with engine.store.read() as u:
        events = u.events.of_subject("task", task_id)
    for ev in events:
        env = ev.envelope
        subj = env.get("subject") or {}
        if env.get("project_id") != project_id or subj.get("type") != "task" or subj.get("id") != task_id:
            continue
        payload = ev.payload or {}
        proj = payload.get("projection")
        if not isinstance(proj, Mapping):
            continue
        if lease is None:
            if proj.get("state") == "LEASED" and (payload.get("command") or {}).get("transition_id") == "T03" \
                    and isinstance(env.get("seq"), int):
                lease = (env["seq"], env.get("id"))
            continue
        if env.get("causation_id") != lease[1]:
            break                                        # the lease transaction's effects are over
        rid = (proj.get("data") or {}).get("current_run_id")
        if isinstance(rid, str):
            run_id = rid
    return None if lease is None or run_id is None else (lease[0], run_id)


def verified_baseline_at(engine: Any, project_id: str, commit: str | None, tree: str | None) -> dict | None:
    """CR-0030: the project's record:verified_baseline of merge commit ``commit`` with Git tree ``tree`` that the
    integration controller wrote ONCE (one logged version, actor BASELINE_WRITER, projection equal to it) with sequence
    >= 1 (an integrated increment, not the owner-accepted intake), as {id, commit, tree, sequence}; None: there is none
    (several such records: the latest sequence)."""
    if not commit or not tree:
        return None
    found = None
    with engine.store.read() as u:
        for p in u.projections.list(f"record:{VERIFIED_BASELINE}"):
            d = thaw(p.data)
            seq = d.get("sequence")
            if d.get("project_id") != project_id or d.get("commit") != commit or d.get("tree") != tree \
                    or not isinstance(seq, int) or isinstance(seq, bool) or seq < 1:
                continue
            versions = [ev for ev in u.events.of_subject(f"record:{VERIFIED_BASELINE}", p.entity_id)
                        if isinstance((ev.payload or {}).get("projection"), Mapping)]
            if len(versions) != 1 or p.version != 1 or thaw(versions[0].envelope.get("actor")) != BASELINE_WRITER \
                    or thaw(versions[0].payload["projection"].get("data")) != d:
                continue
            if found is None or seq > found["sequence"]:
                found = {"id": p.entity_id, "commit": commit, "tree": tree, "sequence": seq}
    return found


def _git(repo: Path, *args: str, env: Mapping[str, str] | None = None, input: bytes | None = None) -> str:
    """What git printed, as text (ids and messages; the names of files are read as bytes, :func:`_git_bytes`)."""
    return _git_bytes(repo, *args, env=env, input=input).decode(errors="backslashreplace")


def _git_bytes(repo: Path, *args: str, env: Mapping[str, str] | None = None, input: bytes | None = None) -> bytes:
    """Git on a run's work tree, whose repository settings are the agent's and never apply (P0A-04)."""
    try:
        with agent_repository(repo) as own:
            r = own.run(*args, env={**_GIT_ENV, **(env or {})}, input=input)
    except TreeRefused as exc:
        raise Conflict(str(exc)) from None
    if r.returncode != 0:
        raise Conflict(f"git {' '.join(args[:2])} failed: {r.stderr.decode(errors='replace').strip()[:300]}")
    return r.stdout


def _head(repo: Path) -> str | None:
    """The commit the work tree's HEAD names (None: no commit yet)."""
    try:
        with agent_repository(repo) as own:
            return own.run("rev-parse", "--verify", "-q", "HEAD^{commit}").stdout.decode().strip() or None
    except TreeRefused as exc:
        raise Conflict(str(exc)) from None


def tree_digest(repo: Path, commit: str) -> str:
    """sha256 over the sorted (mode, path, blob) listing of the commit's tree (independent of the commit hash)."""
    rows = _git_bytes(repo, "ls-tree", "-r", "-z", "--full-tree", commit).split(b"\0")          # -z: names unquoted (V-IA-05)
    return _listing_digest((os.fsdecode(name), *(x.decode() for x in meta.split()[0:3:2]))
                           for meta, _, name in (r.partition(b"\t") for r in rows if r))


def _listing_digest(rows: Iterable[tuple[str, str, str]]) -> str:
    return "sha256:" + hashlib.sha256("\n".join("\x1f".join(x) for x in sorted(rows)).encode("utf-8", "surrogateescape")
                                      ).hexdigest()


def dir_digest(root: Path) -> str:
    """The same digest computed from files on disk (blob = git hash-object of the content)."""
    listing = []
    for p in sorted(root.rglob("*")):
        if (p.is_dir() and not p.is_symlink()) or ".git" in p.relative_to(root).parts:
            continue
        rel = p.relative_to(root).as_posix()
        mode = "120000" if p.is_symlink() else ("100755" if os.access(p, os.X_OK) else "100644")
        data = os.fsencode(os.readlink(p)) if p.is_symlink() else p.read_bytes()
        blob = hashlib.sha1(b"blob %d\x00" % len(data) + data).hexdigest()
        listing.append((rel, mode, blob))
    return _listing_digest(listing)


def _is_empty_dir(repo: Path, name: str) -> bool:
    at = repo / name
    try:
        return at.resolve() == repo.resolve() / name and at.is_dir() and next(at.iterdir(), None) is None
    except OSError:
        return False


def snapshot(repo: Path, ref: str, parent: str | None, message: str, left_out: list[str] | None = None) -> str:
    """Commit the whole work tree (tracked, modified, untracked; ignored files excepted) to `ref` through a private
    index. HEAD, branches, the real index and the work tree are left as they were. What the agent closed against its own user is
    open while git reads it (V-YDD-02: a closed folder was left out without a word). `left_out` receives the paths git cannot take (_add)."""
    with tree_lock(repo):
        was = open_to_owner(repo)
        was += open_to_owner(repo / ".git", write=True)          # V-XCC-06: after `chmod -R a-w .` git could not write its objects
        try:
            return _snapshot(repo, ref, parent, message, left_out)
        finally:
            close_again(was)


_SWAPS: dict[str, threading.RLock] = {}
_SWAPS_GUARD = threading.Lock()


def tree_lock(tree: Path) -> threading.RLock:
    """One lock per work tree of this process: a snapshot is written into the tree's repository while no other thread replaces that
    repository (the copy back of a microVM's drive), so no checkpoint is written into a folder that is being removed."""
    with _SWAPS_GUARD:
        return _SWAPS.setdefault(os.path.realpath(tree), threading.RLock())


def keep_checkpoints(old: Path, new: Path) -> None:
    """``refs/asmh`` of the work tree ``new``, which is about to replace ``old``, becomes that of ``old``: the plane's checkpoints, start
    trees and last-good tags, with their commits. A microVM works on a copy of the run's tree made when it starts, while the plane writes
    these into the tree on the host: they were gone when the copy came back, and no run that failed or was suspended in a microVM could
    be restarted (FR-CP-04, FR-SM-11, FR-VR-09). Nothing the run itself wrote under these names stays. Conflict: they could not be kept."""
    try:
        with agent_repository(old) as mine:
            was = open_to_owner(new / ".git", write=True)
            try:
                with agent_repository(new) as its:
                    left = new / ".git" / "refs" / "asmh"          # first as files: a symbolic, broken or misplaced one would stand in the way
                    if left.is_dir():
                        if not workdirs.remove_tree(left):
                            raise Conflict("what the run wrote as refs/asmh could not be removed")
                    elif os.path.lexists(left):
                        left.unlink()

                    def git(*args: str, input: bytes | None = None) -> bytes:
                        r = its.run(*args, input=input)
                        if r.returncode != 0:
                            raise Conflict(f"git {args[0]} failed: {r.stderr.decode(errors='replace').strip()[:300]}")
                        return r.stdout
                    packed = git("for-each-ref", "--format=delete %(refname)", "refs/asmh")
                    if packed.strip():
                        git("update-ref", "--no-deref", "--stdin", input=packed)
                    git("fetch", "--quiet", "--no-tags", "--no-write-fetch-head", "--no-recurse-submodules", str(mine.dir), "+refs/asmh/*:refs/asmh/*")
            finally:
                close_again(was)
    except TreeRefused as exc:
        raise Conflict(str(exc)) from None


def _add(repo: Path, env: Mapping[str, str]) -> list[str]:
    """`git add -A .`; returns the paths left out. FR-01-4: one path git cannot take (a nested repository without a commit, a file its
    `.gitattributes` encoding does not fit) refused the whole tree, so the run got no checkpoint at all while it was there. Such a path stays
    what the last commit says. Any other failure (no space, a file that cannot be read) still refuses the snapshot."""
    try:
        _git(repo, "add", "-A", ".", env=env)
        return []
    except Conflict:
        rows = _git_bytes(repo, "ls-files", "-o", "--exclude-standard", "-z", env=env) + _git_bytes(repo, "diff-files", "--name-only", "-z", env=env)
    out: list[str] = []

    def take(names: list[bytes]) -> None:
        try:
            _git(repo, "--literal-pathspecs", "add", "-A", "--pathspec-from-file=-", "--pathspec-file-nul", env=env, input=b"\0".join(names))
            return
        except Conflict:
            if len(names) > 1:
                take(names[:len(names) // 2])
                take(names[len(names) // 2:])
                return
            if not names[0].endswith(b"/"):                          # git lists a nested repository, and only that, as a folder
                _git(repo, "hash-object", "-w", "--no-filters", "--", os.fsdecode(names[0]))       # its bytes can be stored: only the rules cannot
            elif _head(repo / os.fsdecode(names[0])) is not None:
                raise
        out.append(os.fsdecode(names[0]).encode(errors="backslashreplace").decode())
    names = sorted({n for n in rows.split(b"\0") if n})
    if names:
        take(names)
    return out


def _snapshot(repo: Path, ref: str, parent: str | None, message: str, left_out: list[str] | None = None) -> str:
    with tempfile.TemporaryDirectory() as d:
        env = {"GIT_INDEX_FILE": str(Path(d) / "index")}
        nested = []
        if _head(repo) is not None:
            _git(repo, "read-tree", "HEAD", env=env)
            nested = [row for row in _git_bytes(repo, "ls-files", "-s", "-z", env=env).split(b"\0") if row.startswith(b"160000 ")]
        # V-VA-01: for a nested repository in the index, `git add` runs `git status` inside it, under that repository's own settings. It
        # is taken out first: `add` then records the commit the nested repository is at, and runs nothing there.
        names = [row.partition(b"\t")[2] for row in nested]
        if names:
            _git(repo, "update-index", "-z", "--force-remove", "--stdin", env=env, input=b"\0".join(names) + b"\0")
        out = _add(repo, env)
        if left_out is not None:
            left_out += out
        # a submodule that was never fetched is an empty directory: it stays what the last commit says
        kept = [row for row, name in zip(nested, names) if _is_empty_dir(repo, os.fsdecode(name))]
        if kept:
            _git(repo, "update-index", "-z", "--index-info", env=env, input=b"\0".join(kept) + b"\0")
        tree = _git(repo, "write-tree", env=env).strip()
    args = ["commit-tree", tree, "-m", message] + (["-p", parent] if parent else [])
    commit = _git(repo, *args).strip()
    _git(repo, "update-ref", ref, commit)
    return commit


class Checkpoints:
    """C02.checkpoints. `workspace_of(run_or_task_data) -> Path` locates the Git work tree of a run (the sandbox
    manager's mount on the control-plane side); `budget_of(view, run_id)` gives the budget snapshot."""

    def __init__(self, engine: Any, *, workspace_of: Callable[[Mapping], Path] | None = None,
                 budget_of: Callable[[Any, str], Any] | None = None, actor: Mapping[str, str] = CONTROLLER,
                 clock: Callable[[], float] | None = None):
        self.engine, self.workspace_of, self.budget_of, self.actor = engine, workspace_of, budget_of, dict(actor)
        self._clock = clock or time.time

    def _lease_problem(self, task: Any, run: Any) -> str | None:
        """FR-CP-15 (AU7-H09n3): a run checkpoint is a worker action under the task's lease. It is refused when the
        lease is gone (revoked), at or after its expiry (whether or not the reaper has run), or when the run's
        fencing token is not the lease's current token."""
        d = task.data
        if d.get("lease_id") is None:
            return "LEASE_REVOKED"
        exp = d.get("lease_expires")
        if not isinstance(exp, (int, float)) or exp <= self._clock():
            return "LEASE_EXPIRED"
        if run.data.get("fencing_token") != d.get("lease_token"):
            return "STALE_FENCING_TOKEN"
        return None

    # ------------------------------------------------------------------------------------------- write
    def _latest(self, view, key: str) -> dict | None:
        best = None
        for p in view.projections(f"record:{CHECKPOINT}"):
            d = thaw(p.data)
            if d.get("key") == key and (best is None or d["seq"] > best["seq"]):
                best = d
        return best

    def write(self, *, run_id: str | None = None, task_id: str | None = None, context_bundle_digest: str,
              adapter_resume_token: str | None = None, verification: Mapping[str, Any] | None = None,
              workspace: Path | None = None, bundle_only: bool = False) -> dict:
        """A RUN checkpoint (run_id; the run's workspace is snapshot) or a VERIFICATION checkpoint (task_id of a
        VERIFYING task; `verification` = {completed_levels, evidence_ids}). Returns the checkpoint record.
        `bundle_only` (RUN scope, C-SW-03): a run whose K1 workspace is read-only changes no tree, and its proposals
        and outputs are already committed or bound by digest, so its checkpoint is the context bundle alone
        (workspace_commit None, bundle_only True): a restart from it is a plain START on a fresh context. The caller
        (C's run_checkpointer) decides it only for read-only workspaces; a tree passed with it is refused."""
        if (run_id is None) == (task_id is None):
            raise ValidationError("a checkpoint is of a run (run_id) or of a verification job (task_id)")
        if bundle_only and (run_id is None or workspace is not None):
            raise ValidationError("a bundle-only checkpoint is of a run and snapshots no work tree")
        if not isinstance(context_bundle_digest, str) or not context_bundle_digest.startswith("sha256:"):
            raise ValidationError("context_bundle_digest must be a sha256: digest")
        with self.engine.store.read() as u:
            view = ReadView(u)
            if run_id is not None:
                run = view.projection("execution_run", run_id)
                if run is None:
                    raise NotFound(f"no execution_run {run_id}")
                task = view.projection("task", run.data.get("task_id"))
                if task is None or task.data.get("current_run_id") != run_id:
                    raise Conflict(f"run {run_id} is not its task's current run: no checkpoint")
                if run.state not in ("RUNNING", "RESUMING", "STARTING"):
                    raise Conflict(f"run {run_id} is {run.state}: nothing to checkpoint")
                problem = self._lease_problem(task, run)
                if problem is not None:
                    raise Conflict(f"run {run_id}: {problem}: no checkpoint", reason=problem)
                scope, key = "RUN", run_id
            else:
                task = view.projection("task", task_id)
                if task is None or task.state != "VERIFYING":
                    raise Conflict(f"task {task_id} is not VERIFYING: no verification checkpoint")
                run = None
                scope, key = "VERIFICATION", task_id
            prev = self._latest(view, key)
            budget = self.budget_of(view, run_id) if (self.budget_of and run_id) else None
        seq = 1 if prev is None else prev["seq"] + 1
        rec: dict[str, Any] = {"scope": scope, "key": key, "run_id": run_id, "task_id": task.entity_id, "seq": seq,
                               "project_id": task.data.get("project_id"), "written_at": float(self._clock()),
                               "context_bundle_digest": context_bundle_digest,
                               "budget_snapshot": thaw(budget) if budget is not None else None}
        if scope == "RUN" and bundle_only:
            rec.update(workspace_commit=None, workspace_snapshot_digest=None, workspace=None, bundle_only=True)
            if adapter_resume_token:
                rec["adapter_resume_token"] = adapter_resume_token
        elif scope == "RUN":
            repo = workspace or (self.workspace_of({**thaw(run.data), "id": run_id}) if self.workspace_of else None)
            if repo is None:
                raise Conflict(f"no workspace located for run {run_id}: no checkpoint (fail closed)")
            left_out: list[str] = []
            commit = snapshot(Path(repo), shadow_ref(run_id, seq), prev and prev.get("workspace_commit"),
                              f"asmh checkpoint {run_id} #{seq}", left_out)
            rec.update(workspace_commit=commit, workspace_snapshot_digest=tree_digest(Path(repo), commit),
                       workspace=str(repo), **({"left_out": left_out[:50]} if left_out else {}))
            if adapter_resume_token:
                rec["adapter_resume_token"] = adapter_resume_token
        else:
            v = thaw(verification or {})
            if not isinstance(v.get("completed_levels"), list) or not isinstance(v.get("evidence_ids"), list):
                raise ValidationError("a verification checkpoint lists completed_levels and evidence_ids")
            rec["verification"] = {"completed_levels": list(v["completed_levels"]),
                                   "evidence_ids": list(v["evidence_ids"])}
        cid = checkpoint_id(key, seq)

        def link(ctx):
            t = ctx.view.projection("task", rec["task_id"])
            if run_id is not None:
                r = ctx.view.projection("execution_run", run_id)
                problem = self._lease_problem(t, r)          # same step as the write: no window after the check
                if problem is not None:
                    raise Conflict(f"run {run_id}: {problem}: no checkpoint", reason=problem)
                patch = {"checkpoint_seq": seq}
                if adapter_resume_token:
                    patch["adapter_resume_token"] = adapter_resume_token
                r = ctx.put_entity("execution_run", run_id, r.state, {**thaw(r.data), **patch}, r.version)
                run_version = r.version
            else:
                run_version = None
            ctx.put_entity(f"record:{CHECKPOINT}", cid, "RECORDED",
                           {**rec, "task_version": t.version, "run_version": run_version,
                            "event_seq": ctx._u.events.last_seq()}, 1)

        self.engine.put_record(CHECKPOINT, cid, rec, project_id=rec["project_id"], actor=self.actor,
                               idempotency_key=f"checkpoint:{key}:{seq}", then=link)
        with self.engine.store.read() as u:
            return thaw(u.projections.get(f"record:{CHECKPOINT}", cid).data)

    # ------------------------------------------------------------------------------------------- guard
    def checkpoint_current(self, ctx: GuardContext):
        t = ctx.entity
        if t.state == "VERIFYING":
            cp = self._latest(ctx.view, t.entity_id)
            if cp is None or cp["scope"] != "VERIFICATION":
                return False, "no verification checkpoint for the task"
            ok = cp.get("task_version") == t.version
            return ok, "verification checkpoint current" if ok else "task changed after its last checkpoint"
        run_id = t.data.get("current_run_id")
        run = ctx.view.projection("execution_run", run_id) if isinstance(run_id, str) else None
        if run is None:
            return False, "no current run"
        cp = self._latest(ctx.view, run_id)
        if cp is None:
            return False, f"no checkpoint for run {run_id}"
        if cp.get("task_version") != t.version or cp.get("run_version") != run.version:
            return False, f"checkpoint #{cp['seq']} of run {run_id} is behind the task or the run"
        return True, f"checkpoint #{cp['seq']} current"

    def guards(self) -> dict:
        return {"checkpoint_current": self.checkpoint_current}

    # ------------------------------------------------------------------------------------------- last good / restore
    def tag_last_good(self, task_id: str) -> dict:
        """checkpoint.tag_last_good (T12, outbox): the task's last-good checkpoint (FR-VR-09: "the last checkpoint
        whose evidence was all PASS"). Idempotent: re-dispatching tags the same checkpoint again.

        Checkpoint 22 full review Fcore-03: only a checkpoint of the task's CURRENT run (the run T12 verified) is ever
        tagged (before, any earlier run's checkpoint stood in when the verified run wrote none: a FAILED attempt's
        workspace became last-good). For a task verified on a candidate commit (the controller's
        ``obligation_set.candidate``) the tagged tree IS the candidate's tree: a run checkpoint whose snapshot digest
        equals the candidate's tree digest, else a checkpoint of the run recorded here from the candidate commit itself
        (its RESTART restores exactly what was verified). A candidate that cannot be resolved in the run's workspace is
        refused (Conflict: nothing is tagged rather than something else)."""
        with self.engine.store.read() as u:
            view = ReadView(u)
            task = view.projection("task", task_id)
            if task is None:
                raise NotFound(f"no task {task_id}")
            if task.state != "SUCCEEDED":
                raise Conflict(f"task {task_id} is {task.state}: only a verified task has a last-good checkpoint")
            run_id = task.data.get("current_run_id")
            run = view.projection("execution_run", run_id) if isinstance(run_id, str) else None
            cands = [thaw(p.data) for p in view.projections(f"record:{CHECKPOINT}")
                     if p.data.get("task_id") == task_id and p.data.get("scope") == "RUN"
                     and p.data.get("run_id") == run_id
                     and not p.data.get("bundle_only")]               # a bundle-only checkpoint has no tree to tag
            obligation_set = thaw(task.data.get("obligation_set"))
            candidate = (obligation_set if isinstance(obligation_set, dict) else {}).get("candidate")
            cur = view.projection(f"record:{LAST_GOOD}", checkpoint_id(task_id, 0))
            context = None
            if run is not None:
                rc = view.projection("record:run_context", run_id)
                context = ((thaw(rc.data) if rc is not None else {}).get("context_bundle") or {}).get("digest")
        if candidate is None:
            if not cands:
                return self._nothing_to_tag(task, run, obligation_set, cur)
            cp = max(cands, key=lambda c: c["seq"])
        else:
            cp = self._candidate_checkpoint(task, run, str(candidate), cands, context)
        _git(Path(cp["workspace"]), "update-ref", last_good_ref(task_id), cp["workspace_commit"])
        data = {"task_id": task_id, "checkpoint": checkpoint_id(cp["key"], cp["seq"]), "run_id": cp["run_id"],
                "seq": cp["seq"], "workspace_commit": cp["workspace_commit"],
                "workspace_snapshot_digest": cp["workspace_snapshot_digest"], "workspace": cp["workspace"],
                "project_id": task.data["project_id"], **({"candidate": candidate} if candidate is not None else {})}
        if cur is not None and thaw(cur.data) == data:
            return data
        self.engine.put_record(LAST_GOOD, checkpoint_id(task_id, 0), data, project_id=task.data["project_id"],
                               actor=self.actor, idempotency_key=f"last-good:{task_id}:{cp['key']}:{cp['seq']}",
                               expected_version=0 if cur is None else cur.version)
        return data

    def _nothing_to_tag(self, task: Any, run: Any, obligation_set: Any, cur: Any) -> dict:
        """The verified run has no work tree to tag (checkpoint 23 fix; real-model runs 41-43: every such row was
        retried 10 times and PARKED, and B7 now holds the project on a parked row). A deterministic, durable outcome,
        never a retried error, but ONLY for what can legitimately have no tree: a NON-BUILD task (C13.2) that the
        verification controller settled EMPTY for its CURRENT run (candidate None, no expected obligation: no commit
        was verified, so nothing binds a last-good tree, Fcore-03) and that run wrote no tree checkpoint (a
        store-profile run's bundle-only checkpoint, C-SW-03, or none: it ended between two checkpoint rounds).
        Anything else (a build task, no or another run's settlement, expected obligations, a vanished run) is a
        genuine failure: Conflict (retried, then parked and escalated to the owner, B7). Recorded as
        record:last_good {tagged: False, outcome: NO_WORK_TREE}: restore refuses it (no tree) and a REGRESSION
        restart treats it as "no last-good" (the run's own last checkpoint applies)."""
        task_id, run_id = task.entity_id, task.data.get("current_run_id")
        os_ = obligation_set if isinstance(obligation_set, dict) else {}
        problems = []
        if task.data.get("kind") in BUILD_KINDS:
            problems.append(f"a {task.data.get('kind')} task is verified on a candidate commit")
        if run is None:
            problems.append("its verified run is gone")
        if not ("candidate" in os_ and os_["candidate"] is None and os_.get("run_id") == run_id
                and os_.get("expected") == [] and os_.get("by") == SETTLED_BY):
            problems.append("no empty obligation set of the verified run (C13.2 settlement by the verification "
                            "controller) is recorded")
        if problems:
            raise Conflict(f"task {task_id} has no checkpoint of its verified run {run_id} to tag: "
                           + "; ".join(problems) + " (fail closed)")
        data = {"task_id": task_id, "run_id": run_id, "project_id": task.data["project_id"], "tagged": False,
                "outcome": "NO_WORK_TREE", "checkpoint": None, "seq": None, "workspace_commit": None,
                "workspace_snapshot_digest": None, "workspace": None,
                "reason": "the verified run wrote no work-tree checkpoint and the task verified no candidate commit"}
        prev = thaw(cur.data) if cur is not None else None
        if prev == data:
            return data
        if prev and prev.get("workspace") and Path(prev["workspace"]).is_dir():
            # an earlier run's tag no longer names the task's last-good (Fcore-03: only the verified run's tree)
            _git(Path(prev["workspace"]), "update-ref", "-d", last_good_ref(task_id))
        self.engine.put_record(LAST_GOOD, checkpoint_id(task_id, 0), data, project_id=task.data["project_id"],
                               actor=self.actor, idempotency_key=f"last-good:{task_id}:none:{run_id}",
                               expected_version=0 if cur is None else cur.version)
        return data

    def _candidate_checkpoint(self, task: Any, run: Any, candidate: str, cands: list, context: str | None) -> dict:
        """Fcore-03: the current run's checkpoint whose tree is the verified candidate's, recorded from the candidate
        commit when the run wrote none (typically: the run committed its result after its last periodic checkpoint)."""
        if run is None:
            raise Conflict(f"task {task.entity_id}: its verified run is gone: no last-good (fail closed)")
        if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", candidate):
            raise Conflict(f"task {task.entity_id}: the verified candidate {candidate!r} is not a commit id")
        repos = [Path(c["workspace"]) for c in sorted(cands, key=lambda c: c["seq"], reverse=True)]
        if not repos and self.workspace_of is not None:
            ws = self.workspace_of({**thaw(run.data), "id": run.entity_id})
            repos = [Path(ws)] if ws is not None else []
        if not repos:
            raise Conflict(f"task {task.entity_id}: no workspace of run {run.entity_id} holds the verified candidate "
                           f"{candidate}: no last-good (fail closed)")
        try:
            want = tree_digest(repos[0], candidate)
        except Conflict:
            raise Conflict(f"task {task.entity_id}: the verified candidate {candidate} is not in run "
                           f"{run.entity_id}'s workspace: no last-good is tagged rather than another tree "
                           f"(fail closed)") from None
        same = [c for c in cands if c.get("workspace_snapshot_digest") == want]
        if same:
            return max(same, key=lambda c: c["seq"])
        seq = 1 + max((c["seq"] for c in cands), default=0)
        with self.engine.store.read() as u:
            prev = self._latest(ReadView(u), run.entity_id)
        seq = max(seq, 1 + (prev["seq"] if prev else 0))
        bundle = (max(cands, key=lambda c: c["seq"])["context_bundle_digest"] if cands else context)
        if not isinstance(bundle, str) or not bundle.startswith("sha256:"):
            raise Conflict(f"task {task.entity_id}: run {run.entity_id} has no context bundle to record with its "
                           f"verified candidate: no last-good (fail closed)")
        commit = _git(repos[0], "rev-parse", "--verify", f"{candidate}^{{commit}}").strip()
        _git(repos[0], "update-ref", shadow_ref(run.entity_id, seq), commit)
        rec = {"scope": "RUN", "key": run.entity_id, "run_id": run.entity_id, "task_id": task.entity_id, "seq": seq,
               "project_id": task.data.get("project_id"), "written_at": float(self._clock()),
               "context_bundle_digest": bundle, "budget_snapshot": None, "workspace_commit": commit,
               "workspace_snapshot_digest": want, "workspace": str(repos[0]), "verified_candidate": candidate,
               "task_version": task.version, "run_version": run.version}
        cid = checkpoint_id(run.entity_id, seq)
        self.engine.put_record(CHECKPOINT, cid, rec, project_id=rec["project_id"], actor=self.actor,
                               idempotency_key=f"checkpoint:{run.entity_id}:{seq}:candidate")
        with self.engine.store.read() as u:
            return thaw(u.projections.get(f"record:{CHECKPOINT}", cid).data)

    def tag_start(self, task_id: str, dependency_id: str | None = None, *, verified_baseline: str | None = None) -> dict:
        """CR-0026 addendum (FR-VR-09 start baseline): the START checkpoint of a task that regressed against the
        verified tree it started from (asmh.verify.regression start_history), recorded before the verification
        controller's T13 so that the repair restarts from it (asmh.sched.task_effects). It is a RUN checkpoint of the
        task's CURRENT (regressing) run whose tree is its dependency's last-good tree (the tree the task was leased on,
        "the last checkpoint whose evidence was all PASS") and whose context bundle is the task's own run's, with
        ``start_of`` naming the dependency's last-good. Idempotent per run and dependency tree.

        Refused (Conflict, nothing recorded) unless: the task is VERIFYING with a current run; ``dependency_id`` is its
        ONLY dependency, of the same project and SUCCEEDED; the dependency's record:last_good is a tagged tree whose
        RUN checkpoint record names the same commit and digest; that commit's tree digest in its workspace equals the
        recorded digest; and the run has a context bundle (its latest RUN checkpoint's, else its recorded start
        context).

        CR-0030: with ``verified_baseline`` (a record:verified_baseline id) the START checkpoint of a regression against
        the verified integration baseline the task was checked out from (``_tag_integration_start``)."""
        if verified_baseline is not None:
            return self._tag_integration_start(task_id, verified_baseline)
        if not isinstance(dependency_id, str):
            raise Conflict(f"task {task_id}: no dependency or verified baseline named: no start checkpoint")
        with self.engine.store.read() as u:
            view = ReadView(u)
            task = view.projection("task", task_id)
            if task is None or not (task.state == "VERIFYING" or (task.state in ("READY", "FAILED_TERMINAL")
                                                                    and _held_start_regression(task, dependency_id))):
                raise Conflict(f"task {task_id} is not VERIFYING (nor a held start-tree regression): no start "
                               "checkpoint")
            deps = list(task.data.get("depends_on") or ())
            if deps != [dependency_id]:
                raise Conflict(f"task {task_id}: {dependency_id} is not its only dependency: no start checkpoint")
            dep = view.projection("task", dependency_id)
            if dep is None or dep.state != "SUCCEEDED" or dep.data.get("project_id") != task.data.get("project_id"):
                raise Conflict(f"task {task_id}: its dependency {dependency_id} is not a SUCCEEDED task of the project")
            lgp = view.projection(f"record:{LAST_GOOD}", checkpoint_id(dependency_id, 0))
            lg = thaw(lgp.data) if lgp is not None else {}
            if lg.get("tagged") is False or lg.get("task_id") != dependency_id or not lg.get("checkpoint") \
                    or not lg.get("workspace_commit") or not lg.get("workspace"):
                raise Conflict(f"task {task_id}: its dependency {dependency_id} has no tagged last-good tree")
            src = view.projection(f"record:{CHECKPOINT}", lg["checkpoint"])
            srcd = thaw(src.data) if src is not None else {}
            if srcd.get("workspace_commit") != lg["workspace_commit"] \
                    or srcd.get("workspace_snapshot_digest") != lg.get("workspace_snapshot_digest") \
                    or srcd.get("task_id") != dependency_id:
                raise Conflict(f"task {task_id}: the last-good checkpoint of {dependency_id} is not its recorded tree")
            # checkpoint 27 (CP26-05): the restore target is the tree the task was LEASED on, never a tree it did not
            # start from (C02's record:start_tree of the task, recorded in its first lease step)
            stp = view.projection(f"record:{START_TREE}", task_id)
            st = thaw(stp.data) if stp is not None else {}
            if st.get("task_id") != task_id or st.get("workspace_snapshot_digest") != lg.get("workspace_snapshot_digest"):
                raise Conflict(f"task {task_id} was not leased on {dependency_id}'s last-good tree (start tree "
                               f"{st.get('workspace_snapshot_digest')}): no start checkpoint")
            run_id = task.data.get("current_run_id")
            run = view.projection("execution_run", run_id) if isinstance(run_id, str) else None
            if run is None or run.data.get("task_id") != task_id:
                raise Conflict(f"task {task_id} has no current run: no start checkpoint")
            mine = [thaw(p.data) for p in view.projections(f"record:{CHECKPOINT}")
                    if p.data.get("key") == run_id and p.data.get("scope") == "RUN"]
            rc = view.projection("record:run_context", run_id)
            context = ((thaw(rc.data) if rc is not None else {}).get("context_bundle") or {}).get("digest")
        start_of = {"task_id": dependency_id, "last_good": checkpoint_id(dependency_id, 0),
                    "checkpoint": lg["checkpoint"], "run_id": lg.get("run_id"), "candidate": lg.get("candidate")}
        for c in mine:
            if c.get("start_of") == start_of:
                return c                                              # idempotent
        if tree_digest(Path(lg["workspace"]), lg["workspace_commit"]) != lg.get("workspace_snapshot_digest"):
            raise Conflict(f"task {task_id}: the last-good commit of {dependency_id} does not hold its recorded tree")
        trees = [c for c in mine if not c.get("bundle_only") and c.get("workspace_commit")]
        bundle = max(trees, key=lambda c: c["seq"])["context_bundle_digest"] if trees else context
        if not isinstance(bundle, str) or not bundle.startswith("sha256:"):
            raise Conflict(f"task {task_id}: run {run_id} has no context bundle for its start checkpoint (fail closed)")
        seq = 1 + max((c["seq"] for c in mine), default=0)
        _git(Path(lg["workspace"]), "update-ref", shadow_ref(run_id, seq), lg["workspace_commit"])
        rec = {"scope": "RUN", "key": run_id, "run_id": run_id, "task_id": task_id, "seq": seq,
               "project_id": task.data.get("project_id"), "written_at": float(self._clock()),
               "context_bundle_digest": bundle, "budget_snapshot": None, "workspace_commit": lg["workspace_commit"],
               "workspace_snapshot_digest": lg["workspace_snapshot_digest"], "workspace": lg["workspace"],
               "start_of": start_of, "task_version": task.version, "run_version": run.version}
        cid = checkpoint_id(run_id, seq)
        self.engine.put_record(CHECKPOINT, cid, rec, project_id=rec["project_id"], actor=self.actor,
                               idempotency_key=f"checkpoint:{run_id}:{seq}:start")
        with self.engine.store.read() as u:
            return thaw(u.projections.get(f"record:{CHECKPOINT}", cid).data)

    def _tag_integration_start(self, task_id: str, baseline_id: str) -> dict:
        """CR-0030: the START checkpoint of a task that regressed against the verified integration baseline it was
        leased on: a RUN checkpoint of its CURRENT (regressing) run whose tree is the task's recorded start tree
        (record:start_tree: the snapshot commit in its work tree), ``start_of`` naming the baseline. Refused (Conflict,
        nothing recorded) unless: the task is VERIFYING (or a held INTEGRATION regression of that baseline); its start
        tree record is the task's and names ``baseline_id`` with the same commit and tree as the baseline record (of
        the project, sequence >= 1); the start tree's commit still holds its recorded digest in its work tree; the run
        has a context bundle. Idempotent per run and baseline."""
        with self.engine.store.read() as u:
            view = ReadView(u)
            task = view.projection("task", task_id)
            if task is None or not (task.state == "VERIFYING" or (task.state in ("READY", "FAILED_TERMINAL")
                                                                    and _held_integration_regression(task, baseline_id))):
                raise Conflict(f"task {task_id} is not VERIFYING (nor a held integration-baseline regression): no "
                               "start checkpoint")
            pid = task.data.get("project_id")
            stp = view.projection(f"record:{START_TREE}", task_id)
            st = thaw(stp.data) if stp is not None else {}
            vb = st.get("verified_baseline") if isinstance(st.get("verified_baseline"), Mapping) else {}
            bp = view.projection(f"record:{VERIFIED_BASELINE}", baseline_id)
            bd = thaw(bp.data) if bp is not None else {}
            if st.get("task_id") != task_id or st.get("project_id") != pid or vb.get("id") != baseline_id \
                    or not st.get("workspace_commit") or not st.get("workspace") \
                    or not str(st.get("workspace_snapshot_digest") or "").startswith("sha256:"):
                raise Conflict(f"task {task_id} was not leased on verified baseline {baseline_id}: no start checkpoint")
            if bd.get("project_id") != pid or not isinstance(bd.get("sequence"), int) or bd["sequence"] < 1 \
                    or (bd.get("commit"), bd.get("tree")) != (vb.get("commit"), vb.get("tree")) \
                    or (st.get("head"), st.get("tree")) != (bd.get("commit"), bd.get("tree")):
                raise Conflict(f"task {task_id}: verified baseline {baseline_id} is not the merge tree it was leased "
                               "on: no start checkpoint")
            run_id = task.data.get("current_run_id")
            run = view.projection("execution_run", run_id) if isinstance(run_id, str) else None
            if run is None or run.data.get("task_id") != task_id:
                raise Conflict(f"task {task_id} has no current run: no start checkpoint")
            mine = [thaw(p.data) for p in view.projections(f"record:{CHECKPOINT}")
                    if p.data.get("key") == run_id and p.data.get("scope") == "RUN"]
            rc = view.projection("record:run_context", run_id)
            context = ((thaw(rc.data) if rc is not None else {}).get("context_bundle") or {}).get("digest")
        start_of = {"verified_baseline": baseline_id, "commit": bd["commit"], "tree": bd["tree"],
                    "start_tree": st["workspace_commit"]}
        for c in mine:
            if c.get("start_of") == start_of:
                return c                                              # idempotent
        if tree_digest(Path(st["workspace"]), st["workspace_commit"]) != st["workspace_snapshot_digest"]:
            raise Conflict(f"task {task_id}: its start tree commit no longer holds its recorded tree")
        trees = [c for c in mine if not c.get("bundle_only") and c.get("workspace_commit")]
        bundle = max(trees, key=lambda c: c["seq"])["context_bundle_digest"] if trees else context
        if not isinstance(bundle, str) or not bundle.startswith("sha256:"):
            raise Conflict(f"task {task_id}: run {run_id} has no context bundle for its start checkpoint (fail closed)")
        seq = 1 + max((c["seq"] for c in mine), default=0)
        _git(Path(st["workspace"]), "update-ref", shadow_ref(run_id, seq), st["workspace_commit"])
        rec = {"scope": "RUN", "key": run_id, "run_id": run_id, "task_id": task_id, "seq": seq, "project_id": pid,
               "written_at": float(self._clock()), "context_bundle_digest": bundle, "budget_snapshot": None,
               "workspace_commit": st["workspace_commit"], "workspace_snapshot_digest": st["workspace_snapshot_digest"],
               "workspace": st["workspace"], "start_of": start_of, "task_version": task.version,
               "run_version": run.version}
        cid = checkpoint_id(run_id, seq)
        self.engine.put_record(CHECKPOINT, cid, rec, project_id=pid, actor=self.actor,
                               idempotency_key=f"checkpoint:{run_id}:{seq}:start")
        with self.engine.store.read() as u:
            return thaw(u.projections.get(f"record:{CHECKPOINT}", cid).data)

    def record_start_tree(self, task_id: str) -> dict:
        """Checkpoint 27 (CP26-05, FR-VR-09 start baseline): ``record:start_tree <task>``, the tree the task was LEASED
        on, recorded in the scheduler's lease step. Only while the task is LEASED on the run its FIRST T03 created
        (nothing of a builder is in the work tree yet) and unchanged since read (the record and that check commit in
        one transaction); written once (a second lease never re-records it). The work tree (tracked, modified and
        untracked files, as a checkpoint) is committed to ``refs/asmh/start/<task>``. Refused (Conflict, nothing
        recorded): another state, a later lease, no locatable work tree."""
        with self.engine.store.read() as u:
            view = ReadView(u)
            task = view.projection("task", task_id)
            if task is None:
                raise NotFound(f"no task {task_id}")
            if task.state != "LEASED":
                raise Conflict(f"task {task_id} is {task.state}: its start tree is recorded only in its lease step")
            pid = task.data.get("project_id")
            run_id = task.data.get("current_run_id")
            run = view.projection("execution_run", run_id) if isinstance(run_id, str) else None
            cur = view.projection(f"record:{START_TREE}", task_id)
        if run is None or run.data.get("task_id") != task_id:
            raise Conflict(f"task {task_id} has no current run: no start tree")
        first = first_lease(self.engine, pid, task_id)
        if first is None or first[1] != run_id:
            raise Conflict(f"task {task_id}: run {run_id} is not the run of its first lease: no start tree")
        if cur is not None:
            d = thaw(cur.data)
            if d.get("run_id") == run_id and d.get("lease_seq") == first[0]:
                return d                                                  # idempotent
            raise Conflict(f"task {task_id} already has a start tree (written once)")
        repo = self.workspace_of({**thaw(run.data), "id": run_id}) if self.workspace_of else None
        if repo is None:
            raise Conflict(f"no work tree located for run {run_id}: no start tree (fail closed)")
        commit = snapshot(Path(repo), start_tree_ref(task_id), None, f"asmh start tree {task_id}")
        head = _head(Path(repo))
        tree = _git(Path(repo), "rev-parse", f"{commit}^{{tree}}").strip()
        # CR-0030: the verified integration baseline the work tree is a clean checkout of (None: none)
        vb = verified_baseline_at(self.engine, pid, head, tree)
        data = {"task_id": task_id, "run_id": run_id, "lease_seq": first[0], "workspace_commit": commit,
                "workspace_snapshot_digest": tree_digest(Path(repo), commit), "tree": tree,
                "head": head, "workspace": str(repo), "project_id": pid,
                **({"verified_baseline": vb} if vb is not None else {})}
        version = task.version

        def unchanged(ctx):
            t = ctx.view.projection("task", task_id)
            if t is None or t.state != "LEASED" or t.version != version:
                raise Conflict(f"task {task_id} moved on before its start tree was recorded (fail closed)")

        self.engine.put_record(START_TREE, task_id, data, project_id=pid, actor=self.actor,
                               idempotency_key=f"start-tree:{task_id}:{run_id}", expected_version=0, then=unchanged)
        with self.engine.store.read() as u:
            return thaw(u.projections.get(f"record:{START_TREE}", task_id).data)

    def handle_tag_last_good(self, item) -> None:
        """Outbox handler for checkpoint.tag_last_good (args: machine task, entity_id)."""
        self.tag_last_good(thaw(item.args)["entity_id"])

    def restore(self, checkpoint: Mapping[str, Any], into: Path) -> str:
        """Materialise a RUN checkpoint into an empty directory; refused unless the files match the recorded digest."""
        into = Path(into)
        if checkpoint.get("bundle_only") or not checkpoint.get("workspace_commit"):
            raise Conflict("a bundle-only checkpoint has no work tree to restore (its restart is a plain START)")
        if into.exists() and any(into.iterdir()):
            raise Conflict(f"{into} is not empty: restore only into an empty directory")
        into.mkdir(parents=True, exist_ok=True)
        repo = Path(checkpoint["workspace"])
        with tempfile.TemporaryDirectory() as d:
            env = {"GIT_INDEX_FILE": str(Path(d) / "index"), "GIT_WORK_TREE": str(into)}
            _git(repo, "read-tree", checkpoint["workspace_commit"], env=env)
            _git(repo, "--work-tree", str(into), "checkout-index", "-a", "-f", env=env)
        got = dir_digest(into)
        if got != checkpoint["workspace_snapshot_digest"]:
            raise Conflict(f"restored files {got} do not match the checkpoint digest "
                           f"{checkpoint['workspace_snapshot_digest']}")
        return got

    def last_good(self, task_id: str) -> dict | None:
        with self.engine.store.read() as u:
            p = u.projections.get(f"record:{LAST_GOOD}", checkpoint_id(task_id, 0))
        return None if p is None else thaw(p.data)


def _held_start_regression(task: Any, dependency_id: str) -> bool:
    """Checkpoint 27 (CP26-05): the task's REGRESSION against its start tree from ``dependency_id`` was held because no
    restore could be recorded (asmh.verify.failure_route: last_failure.regression_baseline START with no restore)."""
    d = thaw(task.data)
    base = (d.get("last_failure") or {}).get("regression_baseline") or {}
    diag = (d.get("current_diagnosis") or {}).get("result") or {}
    return diag.get("recovery_class") == "REGRESSION" and base.get("kind") == "START" \
        and base.get("task_id") == dependency_id and not base.get("restore") and bool(base.get("unrestorable"))


def _held_integration_regression(task: Any, baseline_id: str) -> bool:
    """CR-0030: the task's REGRESSION against the verified integration baseline ``baseline_id`` was held because no
    restore could be recorded (asmh.verify.failure_route: regression_baseline INTEGRATION with no restore)."""
    d = thaw(task.data)
    base = (d.get("last_failure") or {}).get("regression_baseline") or {}
    diag = (d.get("current_diagnosis") or {}).get("result") or {}
    return diag.get("recovery_class") == "REGRESSION" and base.get("kind") == "INTEGRATION" \
        and base.get("verified_baseline") == baseline_id and not base.get("restore") and bool(base.get("unrestorable"))


__all__ = ["BASELINE_WRITER", "CHECKPOINT", "LAST_GOOD", "START_TREE", "VERIFIED_BASELINE", "Checkpoints",
           "checkpoint_id", "dir_digest", "first_lease", "last_good_ref", "shadow_ref", "snapshot", "start_tree_ref",
           "tree_digest", "verified_baseline_at"]
