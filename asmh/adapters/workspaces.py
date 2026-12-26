"""Increment workspaces: RequestBuilder's `workspace` port on the composed control plane (S1.17.8, FR-CX-05).

A task's run starts in a workspace warm-started from the project's latest VERIFIED baseline, never from a fresh
checkout of whatever a branch points at:

* the first start of a task calls the control plane's increment port (`ControlPlane.increment_workspace`: D's
  record:verified_baseline written once by the integration controller, its evidence re-verified against B's store
  and the versions in force, the merge commit checked out with the integration-verified tree, as a self-contained
  repository with no link back to the project repository) into a staging directory, records
  `record:increment_workspace` for the task (ref, staging name, mode, baseline digest, workspace commit), then
  renames the staging directory to `<root>/inc/<task id>`;
* later starts of the same task (a retry, a redelivered start) reuse that workspace only while it is still a git
  repository whose history contains the recorded baseline commit; anything else is refused. A crash between the
  record and the rename is finished by the next start (the recorded staging directory is renamed);
* no verified baseline, a forged or rewritten baseline, or evidence that no longer verifies: the increment port
  raises PreconditionFailed and the start is refused (no fallback checkout);
* a task that only reads the product (planning, design, discovery, elicitation; CORE2-02) gets the same kind of checkout
  once something was merged, made by `ControlPlane.baseline_view` and marked `view` in its record;
* the mount mode is the trust-zone profile's (B's role matrix): builder rw, planner ro; a role whose profile has no
  workspace mount gets no workspace at all (PolicyDenied).

A staging directory left by a crash before the record (no record: no run ever received it) is ours by name and is
removed before the next checkout. A directory at the task's ref with no record is not ours: refused, never deleted.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import uuid
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from asmh.core.api import PolicyDenied, PreconditionFailed, thaw

RECORD = "increment_workspace"
ACTOR = {"id": "asmh-adapter-manager", "kind": "service"}


def _git(cwd: Path, *args: str) -> tuple[int, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    r = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="backslashreplace", env=env, check=False)
    return r.returncode, r.stdout.strip()


def workspace_mode(role: Any) -> str:
    """The workspace mount mode of a role's trust-zone profile (B's role matrix); PolicyDenied if it has none."""
    from asmh.security.api import role_matrix
    row = role_matrix().get(role) if isinstance(role, str) else None
    mode = None if row is None else row["stores"].get("workspace")
    if mode not in ("ro", "rw"):
        raise PolicyDenied(f"role {role!r} has no workspace mount in its trust-zone profile (fail closed)")
    return mode


def run_profile(task: Mapping[str, Any], run: Mapping[str, Any] | None = None) -> str | None:
    """A run's execution profile from committed state (CR-0014): run.profile, else the VERIFICATION_JOB's assurance
    profile (D's C13.14 table), else the task's role."""
    if run is not None and isinstance(run.get("profile"), str):
        return run["profile"]
    if task.get("kind") == "VERIFICATION_JOB":
        from asmh.verify.api import profile_for
        return profile_for(task.get("assurance_type"))["id"]
    return task.get("role")


AGENT_RUN_KINDS = ("DISCOVERY", "ELICITATION", "RESEARCH", "DESIGN", "PLANNING", "IMPLEMENTATION", "REPAIR",
                   "VERIFICATION_JOB")
# The role a task of each kind is created with (A's open_planning_task: research for RESEARCH, else planner; the task
# graph's IMPLEMENTATION/REPAIR tasks are builder work; a VERIFICATION_JOB's profile comes from its assurance type).
KIND_ROLE = {"RESEARCH": "research", "IMPLEMENTATION": "builder", "REPAIR": "builder", "VERIFICATION_JOB": "verifier"}
PROBE_WORKSPACE = "projects/qualification-probe"


def agent_run_launch(kind: str, *, adapter: Any, workspace_ref: str = PROBE_WORKSPACE,
                     assurance_type: str | None = None, run_id: str = "run_01QPRBQPRBQPRBQPRBQPRBQPRB"
                     ) -> tuple[str, list[str]]:
    """CP17-03 (hidden-variant store isolation by actual mount enforcement): `(image, flags)` the adapter boots for an
    agent run of task `kind`, by the same code the real start uses: the execution profile (`run_profile`), its only
    K1 workspace (`expected_workspace`, as k1_workspace_of) and the adapter's `launch_spec` (what `_launch` boots).
    Nothing is created or served. A VERIFICATION_JOB needs its `assurance_type` (TEST_AUTHORING -> test_author, a
    store profile working in /assurance). `workspace_ref` is the workspace a workspace profile mounts."""
    from asmh.adapters.container.stores import expected_workspace
    if kind not in AGENT_RUN_KINDS:
        raise PolicyDenied(f"no agent run of task kind {kind!r}")
    if (kind == "VERIFICATION_JOB") != (assurance_type is not None):
        raise PolicyDenied("an assurance_type is given exactly for a VERIFICATION_JOB")
    task = {"kind": kind, "role": KIND_ROLE.get(kind, "planner"), "assurance_type": assurance_type}
    profile = run_profile(task)
    try:
        want = expected_workspace(profile, run_id)
    except KeyError:
        raise PolicyDenied(f"{kind}: no execution profile with a working directory (fail closed)") from None
    request = {"run_id": run_id, "task_id": "tsk_01QPRBQPRBQPRBQPRBQPRBQPRB", "role": task["role"], "task_kind": kind,
               "workspace": {"ref": want.get("ref", workspace_ref), "mode": want["mode"]}}
    image, _argv, flags = adapter.launch_spec(request, profile=profile)
    return image, flags


def k1_workspace_of(store: Any, *, workspace: Callable[[Mapping[str, Any]], Mapping[str, str]] | None = None
                    ) -> Callable[[str], dict[str, str]]:
    """`run_id -> {ref, mode}`: the K1 workspace RequestBuilder puts in a run's start request, for any plane (B's
    SandboxManager workspace_of). A profile without a workspace mount gets its own input store (CR-0014,
    the bare store name, ro); a workspace profile gets `workspace(task)` (the plane's RequestBuilder workspace
    port; without one, the default per-project layout `projects/<project id>` at the profile's mode). Unknown run,
    task or profile: PolicyDenied (fail closed)."""
    from asmh.adapters.container.stores import expected_workspace

    def of(run_id: str) -> dict[str, str]:
        with store.read() as u:
            run = u.projections.get("execution_run", run_id)
            task = u.projections.get("task", run.data.get("task_id")) if run is not None else None
        if task is None:
            raise PolicyDenied(f"run {run_id}: no committed run with a task (fail closed)")
        t = {**thaw(task.data), "id": task.entity_id, "current_run_id": run_id}
        try:
            want = expected_workspace(run_profile(t, thaw(run.data)), run_id)
        except KeyError:
            raise PolicyDenied(f"run {run_id}: no execution profile with a working directory (fail closed)") from None
        if "ref" in want:
            return dict(want)
        if workspace is not None:
            got = dict(workspace(t))
            if got.get("mode") != want["mode"]:
                raise PolicyDenied(f"run {run_id}: workspace mode {got.get('mode')!r} is not the profile's "
                                   f"{want['mode']!r}")
            return got
        return {"ref": f"projects/{t['project_id']}", "mode": want["mode"]}
    return of


def increment_record(engine: Any, task_id: str) -> dict[str, Any] | None:
    """The task's recorded checkout (record:increment_workspace), or None. Checkpoint 29 (trust anchor of a reused
    checkout): the record must be the one IncrementWorkspaces wrote once, as the adapter manager, naming the task's own
    ref; a record rewritten later, written by anyone else or naming another path names a tree nobody checked out from a
    verified baseline: PreconditionFailed, the tree is never handed out."""
    with engine.store.read() as u:
        p = u.projections.get(f"record:{RECORD}", task_id)
        ev = None if p is None else next(iter(u.events.since(p.last_seq - 1, limit=1)), None)
    if p is None:
        return None
    writer = dict((ev.envelope.get("actor") if ev is not None else None) or {})
    if p.version != 1 or ev is None or ev.seq != p.last_seq or writer.get("id") != ACTOR["id"]:
        raise PreconditionFailed(f"increment workspace record of {task_id} was not written once by the adapter "
                                 f"manager (writer {writer.get('id')!r}, version {p.version}): not handed out")
    data = thaw(p.data)
    if data.get("ref") != f"inc/{task_id}" or data.get("task_id") != task_id:
        raise PreconditionFailed(f"increment workspace record of {task_id} names another task or ref: not handed out")
    return data


class IncrementWorkspaces:
    """`workspace(task) -> {ref, mode}` for RequestBuilder. `increment(task_id, *, repo, workspace)` is the control
    plane's increment port (returns an IncrementStart); `engine.put_record` / `store.read` persist the per-task
    workspace so a restarted control plane reuses it."""

    def __init__(self, engine: Any, increment: Callable[..., Any], *, repo: str | os.PathLike,
                 root: str | os.PathLike, view: bool = False):
        self.view = view                    # CORE2-02: checkouts of tasks that only read the product
        self.engine, self.increment = engine, increment
        self.repo, self.root = Path(repo).resolve(), Path(root).resolve()

    def ref_of(self, task_id: str) -> str:
        if not isinstance(task_id, str) or not task_id or "/" in task_id or task_id.startswith("."):
            raise PolicyDenied(f"not a task id: {task_id!r}")
        return f"inc/{task_id}"

    def ref_for_run(self, run_id: str) -> str:
        """The run's task's workspace ref, for ContainerSandboxBackend(workspace_ref_of=...): deterministic, so B's
        sandbox.create can plan the mount before runtime.start has checked the workspace out."""
        with self.engine.store.read() as u:
            run = u.projections.get("execution_run", run_id)
        if run is None:
            raise PreconditionFailed(f"no run {run_id}")
        return self.ref_of(run.data.get("task_id"))

    def record(self, task_id: str) -> dict[str, Any] | None:
        return increment_record(self.engine, task_id)

    def __call__(self, task: Mapping[str, Any]) -> dict[str, str]:
        task_id = task.get("id")
        mode = workspace_mode(task.get("role"))
        if self.view and mode != "ro":
            raise PolicyDenied(f"task {task_id}: a view of the verified baseline is read-only, its profile mounts {mode}")
        ref = self.ref_of(task_id)
        path = self.root / ref
        rec = self.record(task_id)
        if rec is not None:
            self._finish_or_check(rec, path)
            return {"ref": rec["ref"], "mode": rec["mode"]}
        if path.exists() or path.is_symlink():
            raise PreconditionFailed(f"{path} exists but no increment workspace was recorded for {task_id}: "
                                     "refusing to use or remove it")
        path.parent.mkdir(parents=True, exist_ok=True)
        for old in path.parent.glob(f".staging-{task_id}-*"):          # ours by name, never handed to a run
            shutil.rmtree(old)
        staging = f".staging-{task_id}-{uuid.uuid4().hex[:12]}"
        start = self.increment(task_id, repo=self.repo, workspace=path.parent / staging)
        self.engine.put_record(RECORD, task_id, {
            "task_id": task_id, "ref": ref, "staging": staging, "mode": mode,
            "baseline_digest": start.baseline_digest, "workspace_commit": start.workspace_commit,
            "evidence": list(start.evidence), **({"view": True} if self.view else {})},
            project_id=task.get("project_id"), actor=ACTOR, idempotency_key=f"checkout:{task_id}")
        os.rename(path.parent / staging, path)
        return {"ref": ref, "mode": mode}

    def _finish_or_check(self, rec: Mapping[str, Any], path: Path) -> None:
        if rec.get("ref") != self.ref_of(rec.get("task_id")):
            raise PreconditionFailed(f"increment workspace record of {rec.get('task_id')} names another ref")
        staged = path.parent / str(rec.get("staging"))
        if not path.exists() and not path.is_symlink() and staged.is_dir():
            os.rename(staged, path)                          # crash between record and rename: finish it
        if path.is_symlink() or not (path / ".git").is_dir():
            raise PreconditionFailed(f"increment workspace of {rec['task_id']} is gone or not a self-contained "
                                     "repository: not checked out again")
        rc, _ = _git(path, "merge-base", "--is-ancestor", rec["workspace_commit"], "HEAD")
        if rc != 0:
            raise PreconditionFailed(f"increment workspace of {rec['task_id']} no longer descends from its "
                                     f"verified baseline {rec['workspace_commit']}")


__all__ = ["AGENT_RUN_KINDS", "agent_run_launch", "ACTOR", "RECORD", "IncrementWorkspaces", "increment_record",
           "workspace_mode"]


def container_confinement_of(store: Any) -> Callable[[Any], dict[str, str] | None]:
    """`run -> {workspace_root, outputs_root}`: the trusted write roots of a container-runtime run as the runtime sees
    them (ControlPlane.run_permissions(confinement_of=...), B's deny floor), from committed state only, never from
    tool params. A workspace profile works in /workspace; a profile without a workspace mount (CR-0014) works in its
    own read-only input store's mount and writes only its run outputs, under OUTPUTS_ROOT. `run` is a run id or a
    run view with `run_id`. Unknown run, task or profile: None (no roots, so the floor refuses every write)."""
    from asmh.adapters.experiments import PROFILE as EXPERIMENT_PROFILE
    from asmh.adapters.container.stores import OUTPUTS_ROOT, PRIMARY_STORE, STORE_MOUNT, WORKSPACE_MOUNT, \
        expected_workspace

    def of(run: Any) -> dict[str, str] | None:
        run_id = run if isinstance(run, str) else getattr(run, "run_id", None)
        if not isinstance(run_id, str):
            return None
        with store.read() as u:
            rv = u.projections.get("execution_run", run_id)
            task = u.projections.get("task", rv.data.get("task_id")) if rv is not None else None
        if task is None:
            return None
        t = {**thaw(task.data), "id": task.entity_id, "current_run_id": run_id}
        try:
            prof = run_profile(t, thaw(rv.data))
            expected_workspace(prof, run_id)
        except Exception:       # noqa: BLE001 - no known profile: no roots (fail closed)
            return None
        st = PRIMARY_STORE.get(prof)
        if st is not None and prof != EXPERIMENT_PROFILE:         # an experiment works in its scratch workspace
            return {"workspace_root": STORE_MOUNT[st], "outputs_root": OUTPUTS_ROOT}
        return {"workspace_root": WORKSPACE_MOUNT, **({"outputs_root": OUTPUTS_ROOT} if prof == EXPERIMENT_PROFILE else {})}

    return of
