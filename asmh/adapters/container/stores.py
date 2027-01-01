"""CR-0014 (APPROVED 2026-12-13): the K1 `workspace` is the run's working directory, bound to the run's trust-zone
profile. The runtime adapter enforces it on its own, before any container exists (the sandbox manager checks the
plan independently, workstream B):

* a profile whose trust-zone mounts include `workspace` (planner ro, builder rw): `workspace.ref` names a directory
  under the adapter's workspace root (no `store:` ref), at exactly the profile's mode;
* a profile without a `workspace` mount: `workspace.ref` must be exactly the name of its primary store (`context_bundle`
  or `assurance_inputs`, CR-0014 items 2-3: one of the profile's mounts) with mode `ro`; the per-run location is the
  adapter's host-side resolution (`store_dir(store, run)`), never part of the ref. The primary store is the profile's own input store (research, semantic_judge -> context_bundle;
  test_author, trace_discovery -> assurance_inputs), which must itself be an ro mount of that profile;
* research_experiment (S2.6.1) has no `workspace` mount either, so its K1 workspace is `context_bundle`, ro (K5 allows
  a RESEARCH start only ro). Its writable `scratch_workspace` is a mount of the trust-zone profile, never named by the start
  request: the adapter derives it from the run's task (asmh.adapters.experiments) and the run works there;
* nothing else: any other ref, a writable mode, an absolute ref, `..`, backslashes or NUL are refused.

The store directory is created by the adapter for the run (outside every workspace and every repository), holds only
the run's own input file, contains no link, and is mounted read-only at the store's mount point, which is the
working directory. No other store is mounted, so a test author never sees a workspace, builder output, candidate code
or the protected suite (SR-15). Trust-zones.yaml stays the only source of mounts and modes; K1/K5 are unchanged."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Mapping

PRIMARY_STORE = {"research": "context_bundle", "research_experiment": "context_bundle", "semantic_judge": "context_bundle",
                 "test_author": "assurance_inputs", "trace_discovery": "assurance_inputs"}
STORE_MOUNT = {"context_bundle": "/task", "assurance_inputs": "/assurance"}
WORKSPACE_MOUNT = "/workspace"            # a workspace profile's working directory in the container
OUTPUTS_ROOT = "/tmp/asmh-outputs"        # CR-0014: a store profile's run outputs (tmpfs in the sandbox)
STORE_FILE = {"context_bundle": "context-bundle", "assurance_inputs": "assurance-inputs.json"}
STORE_PREFIX = "store:"


def profile_stores(profile: str) -> dict[str, str]:
    from asmh.security.api import role_matrix
    row = role_matrix().get(profile)
    if row is None or row.get("zone") != "Z4":
        raise KeyError(profile)
    return {s: m for s, m in row["stores"].items() if m != "none"}


def expected_workspace(profile: str, run_id: str) -> dict[str, str]:
    """The only K1 workspace a run of this profile may name (for a workspace profile: the mode; ref is the task's)."""
    stores = profile_stores(profile)
    if "workspace" in stores:
        return {"mode": stores["workspace"]}
    store = PRIMARY_STORE.get(profile)
    if store is None or stores.get(store) != "ro":
        raise KeyError(profile)
    return {"ref": store, "mode": "ro"}


def workspace_problems(profile: str | None, run_id: str, workspace: Mapping[str, Any] | None) -> list[str]:
    """Why the start request's workspace is not the one the profile allows (empty: allowed)."""
    if not isinstance(workspace, Mapping) or not isinstance(workspace.get("ref"), str):
        return ["start request has no workspace {ref, mode}"]
    ref, mode = workspace["ref"], workspace.get("mode")
    bad = [c for c in ("..", "\\", "\0") if c in ref]
    if bad or ref.startswith("/") or not ref.strip():
        return [f"workspace ref {ref!r} is not a plain relative reference (traversal refused)"]
    try:
        want = expected_workspace(profile, run_id) if isinstance(profile, str) else None
    except KeyError:
        want = None
    if want is None:
        return [f"no Z4 execution profile {profile!r} with a working directory (fail closed)"]
    if mode != want["mode"]:
        return [f"profile {profile} works {want['mode']}, the start request asks {mode!r}"]
    if "ref" in want:
        if ref != want["ref"]:
            return [f"profile {profile} has no workspace mount: its working directory is {want['ref']!r}, "
                    f"not {ref!r}"]
    elif ref in STORE_MOUNT or ref.startswith(STORE_PREFIX):
        return [f"profile {profile} works in its workspace, not in a store ({ref!r})"]
    return []


def store_of(ref: str) -> str | None:
    """The input store a K1 workspace ref names (CR-0014: the bare store name), else None (a workspace ref)."""
    return ref if ref in STORE_MOUNT else None


def link_problems(root: Path, directory: Path) -> list[str]:
    """The store directory must lie under the adapter's store root, be a real directory, and contain no link (a
    symlink could point a read of the mount out of the store)."""
    root, out = root.resolve(), []
    if directory.is_symlink() or directory.resolve().parent.parent != root:
        return [f"store directory {directory} escapes the adapter's store root"]
    for dirpath, dirnames, filenames in os.walk(directory, followlinks=False):
        for n in dirnames + filenames:
            if (Path(dirpath) / n).is_symlink():
                out.append(f"link escape: {Path(dirpath, n).relative_to(directory)} in the store directory")
    return out


__all__ = ["PRIMARY_STORE", "STORE_MOUNT", "STORE_FILE", "STORE_PREFIX", "expected_workspace", "workspace_problems",
           "store_of", "profile_stores", "link_problems"]
